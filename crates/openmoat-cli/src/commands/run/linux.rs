//! `moat run` on Linux: Landlock rules generated for the session
//! (`crate::sandbox::landlock`) and a seccomp filter (`crate::sandbox::seccomp`),
//! applied to a thread of its own that starts the agent. Both restrict the
//! calling thread and what it starts, so OpenMoat's proxy thread stays
//! unrestricted and keeps its audit log and its network. Landlock limits TCP by
//! port only, so where bubblewrap can make one the agent also gets a network
//! namespace of its own (`linux/netns.rs`), whose mounts cover in the project
//! what the policy denies, and `moat` inside it applies the rules and filter;
//! elsewhere `moat run` says the network is restricted by port only, and grants
//! the project entry by entry (`crate::sandbox::landlock::entries`, ADR-090).
//! In the Isolated tier (`linux/isolate.rs`), the default where
//! bubblewrap works (ADR-080), the agent starts in bubblewrap's own view of the
//! machine, and `moat` inside it applies the same rules and filter.

use std::path::Path;
use std::process::{Command, ExitStatus};

use anyhow::{Context as _, Result, bail};
use landlock::{
    ABI, Access, AccessFs, AccessNet, CompatLevel, Compatible, NetPort, Ruleset, RulesetAttr,
    RulesetCreated, RulesetCreatedAttr, RulesetError, Scope, path_beneath_rules,
};
use openmoat_core::boundary::LaunchCheck;
use openmoat_core::{EvalContext, Policy, ProjectTop};
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule,
};

use super::isolation::Offered;
use crate::sandbox::bwrap::shared::Shared;
use crate::sandbox::landlock::Rules;
use crate::sandbox::seccomp::{SOCKET_ARGS, SOCKETPAIR_TYPES};
use crate::sandbox::{
    Grants, Report, exposure, kernel_self_in_writes, landlock_entries, landlock_rules,
    missing_hook_settings, netns_masks, netns_project_masks, netns_project_masks_near_top,
    session_tmpdir,
};

/// The kernel's Landlock ABI, read without restricting anything (ADR-082).
mod abi;
/// `openmoat vm-init`: the guest's first process under macOS's Isolated
/// tier (ADR-146), with the same rules and launch check.
pub(super) mod guest;
/// `moat run --isolate`: bubblewrap around the same rules.
mod isolate;
/// The check after the agent starts, and its report from inside bubblewrap.
mod launch;
/// `moat run`: the agent's own network namespace, where bubblewrap runs.
mod netns;
/// `moat run --listen`: the agent's port, forwarded from this machine's loopback.
mod serve;

/// The first ABI that restricts TCP connections (Linux 6.7). An older kernel
/// is refused rather than run with the network open.
const ABI_REQUIRED: ABI = ABI::V4;

/// Calls the agent may not make at all. An `io_uring` ring creates sockets
/// (`IORING_OP_SOCKET`) without the `socket()` call the filter checks. ptrace
/// and `process_vm_*` would let a command the agent starts read or change
/// another process in the sandbox, such as the agent and the tokens in its
/// memory; debuggers such as `strace` and `gdb` do not work in here. The
/// kernel keyrings (`keyctl`, `add_key`, `request_key`) hold the person's
/// session keys (Kerberos tickets, filesystem keys), which Landlock does not
/// cover. `setns()` joins a namespace that exists already (another of the
/// person's containers, through `/proc/<pid>/ns`), which [`CLONE_NAMESPACES`]
/// keeps the agent from creating. `pidfd_getfd()` copies an open file of
/// another process (a socket, a token file the agent holds open) into the
/// caller, past every path rule; `pidfd_open()`, which runtimes wait for
/// their children with, stays allowed.
const DENIED: [i64; 11] = [
    libc::SYS_io_uring_setup,
    libc::SYS_io_uring_enter,
    libc::SYS_io_uring_register,
    libc::SYS_ptrace,
    libc::SYS_process_vm_readv,
    libc::SYS_process_vm_writev,
    libc::SYS_keyctl,
    libc::SYS_add_key,
    libc::SYS_request_key,
    libc::SYS_setns,
    libc::SYS_pidfd_getfd,
];

/// The flags that make `clone()` and `unshare()` create a namespace (mount,
/// cgroup, UTS, IPC, user, PID, network). A new user namespace gives a command
/// every capability inside it and a fresh view in which to mount over what
/// the sandbox hides; the others need it unprivileged. Containers, Chromium's
/// own sandbox and bubblewrap cannot start in here.
const CLONE_NAMESPACES: [u64; 7] = [
    0x0002_0000,
    0x0200_0000,
    0x0400_0000,
    0x0800_0000,
    0x1000_0000,
    0x2000_0000,
    0x4000_0000,
];

/// `CLONE_NEWTIME`, which `unshare()` takes too; in `clone()`'s flags that bit
/// is part of the exit signal.
const CLONE_NEWTIME: u64 = 0x80;

/// x32 programs on x86-64 make calls under the same architecture, numbered
/// from [`X32`]: the filter refuses their `socket()` and the calls above.
/// A call made under another architecture (32-bit `int 0x80`, which has
/// `socketcall`) kills the process.
#[cfg(target_arch = "x86_64")]
const X32_DENIED: &[i64] = &[41, 425, 426, 427, 521, 539, 540, 248, 249, 250, 308, 438];
#[cfg(not(target_arch = "x86_64"))]
const X32_DENIED: &[i64] = &[];
const X32: i64 = 0x4000_0000;

/// `clone()`, `unshare()` and `clone3()` under x32, numbered from [`X32`].
#[cfg(target_arch = "x86_64")]
const X32_NAMESPACE_CALLS: [&[i64]; 3] = [&[56], &[272], &[435]];
#[cfg(not(target_arch = "x86_64"))]
const X32_NAMESPACE_CALLS: [&[i64]; 3] = [&[], &[], &[]];

/// `ioctl()` requests the agent may not make on any file. `TIOCSTI` pushes
/// characters into the input of the terminal the agent shares with the user,
/// whose shell reads and runs them once the agent exits, outside every sandbox
/// (CVE-2017-5226); `TIOCLINUX` does the same on a Linux console through its
/// paste buffer. The kernel reads the request as 32 bits, so does the filter.
const TERMINAL_INPUT: [libc::Ioctl; 2] = [libc::TIOCSTI, libc::TIOCLINUX];

/// Calls that send on a socket, with the index of their `flags` argument.
/// With `MSG_FASTOPEN` such a call connects an unconnected TCP socket itself
/// (TCP Fast Open, `tcp_sendmsg_fastopen`), without the `connect()` whose LSM
/// hook Landlock's port rule checks; refused, so where the network is
/// restricted by port only a command cannot reach another port that way.
const SENDS: [(i64, u8); 3] = [
    (libc::SYS_sendto, 3),
    (libc::SYS_sendmsg, 2),
    (libc::SYS_sendmmsg, 3),
];

/// The same calls under x32, numbered from [`X32`].
#[cfg(target_arch = "x86_64")]
const X32_SENDS: &[(i64, u8)] = &[(44, 3), (518, 2), (538, 3)];
#[cfg(not(target_arch = "x86_64"))]
const X32_SENDS: &[(i64, u8)] = &[];

/// `socketpair()` under x32, numbered from [`X32`].
#[cfg(target_arch = "x86_64")]
const X32_SOCKETPAIR: &[i64] = &[53];
#[cfg(not(target_arch = "x86_64"))]
const X32_SOCKETPAIR: &[i64] = &[];

/// `ioctl()` under x32, numbered from [`X32`].
#[cfg(target_arch = "x86_64")]
const X32_IOCTL: &[i64] = &[514];
#[cfg(not(target_arch = "x86_64"))]
const X32_IOCTL: &[i64] = &[];

/// The agent, ready to start in its sandbox.
pub struct Confined {
    command: Command,
    report: Report,
    /// The Landlock rules and seccomp filters of the thread that starts the
    /// agent; `None` under bubblewrap, where `inside` applies them.
    restrict: Option<(RulesetCreated, Vec<BpfProgram>)>,
    /// What bubblewrap's session created, removed when it ends.
    _session: Option<isolate::Session>,
    /// Where the sandbox is weaker than `moat run` promises: printed before
    /// the agent starts.
    warning: Option<String>,
    /// What the Lightweight tier covers inside the project and what it leaves
    /// open there (`tier.rs`, ADR-090): printed before the agent starts.
    project: Option<String>,
    /// The person's policy opened the project's top (`sandbox.project_top:
    /// writable`, ADR-090): the run writes that to the audit log.
    top_open: bool,
    /// Hook settings missing in the project when the agent starts, which
    /// nothing covers without a network namespace: each that exists when the
    /// agent exits is named.
    watch: Vec<String>,
}

pub fn confine(
    policy: &Policy,
    ctx: &EvalContext,
    grants: Grants,
    program: &Path,
    state: &Path,
) -> Result<Confined> {
    let port = grants.proxy_port;
    let writes = grants.writes.clone();
    let entries = grants.clone();
    let generated = landlock_rules(policy, ctx, grants)?;
    refuse_exposed(state, &generated.rules, false)?;
    // Built here also where `inside` applies them: a kernel without Landlock
    // ABI 4 is refused before anything starts.
    let agent = restricted(&generated.rules, generated.report, Command::new(program))?;
    // No port: Landlock allows no TCP connection at all, and no namespace is made.
    let network = match port {
        Some(port) => match netns::network() {
            netns::Network::Namespace(bwrap) => Ok((bwrap, port)),
            netns::Network::PortOnly(why) => Err(Some((port, why))),
        },
        None => Err(None),
    };
    match network {
        Ok((bwrap, port)) => {
            // What the deny rules name inside the read roots and `--write`
            // paths, which Landlock grants whole, and in the project the
            // Isolated tier's masks, with the placeholders they need.
            let mut masks = netns_masks(policy, ctx, &generated.rules)?;
            // Held before the project is looked at (`isolate::Session`).
            let shared = Shared::take(state, isolate::project_of(ctx))?;
            // A project too large to walk, or with a name no mount can take,
            // still starts as before, covered near its top and saying so.
            let (project, notice) = match netns_project_masks(policy, ctx) {
                Ok(project) => (project, super::tier::NAMESPACED.to_owned()),
                Err(error) => (
                    netns_project_masks_near_top(policy, ctx)?,
                    super::tier::namespaced_near_top(&format!("{error:#}")),
                ),
            };
            masks.extend(project.mounts);
            let mut agent = netns::namespaced(
                &bwrap,
                &generated.rules,
                &masks,
                (&project.placeholders, shared),
                agent.report,
                program,
                &ctx.cwd,
                port,
            )?;
            agent.project = Some(notice);
            Ok(agent)
        }
        Err(port_only) => {
            if let (Some(port), Some((_, why))) = (generated.rules.bind_port, &port_only) {
                bail!("{}", listen_refusal(port, why));
            }
            if let Some((_, why)) = &port_only {
                // Only the namespace's mounts keep these from commands inside
                // a `--write` path: without it, refuse rather than leave them open.
                let held = kernel_self_in_writes(policy, ctx, &writes)?;
                if let Some(refusal) = exposure::kernel_self_refusal(&held, why) {
                    bail!("{refusal}");
                }
            }
            // No mount can cover inside the project: it is granted entry by
            // entry instead (ADR-090), unless the person's own policy opens
            // its top (`sandbox.project_top: writable`), which is on record.
            let top_open = policy.project_top() == ProjectTop::Writable;
            let (mut agent, notice) = if top_open {
                (agent, super::tier::PORT_ONLY_TOP_OPEN.to_owned())
            } else {
                let (split, open) = landlock_entries(policy, ctx, entries)?;
                refuse_exposed(state, &split.rules, false)?;
                let agent = restricted(&split.rules, split.report, Command::new(program))?;
                (agent, super::tier::port_only(&open))
            };
            agent.top_open = top_open;
            if let Some((port, why)) = &port_only {
                let masks = netns_masks(policy, ctx, &generated.rules)?;
                agent.warning = Some(netns::port_only_notice(*port, why, &masks));
            }
            agent.project = Some(notice);
            agent.watch = missing_hook_settings(policy, ctx)?;
            Ok(agent)
        }
    }
}

/// What a Linux session sets for a process, kept under `openmoat run`'s
/// environment allowlist (ADR-077).
pub const BASE_ENV: &[&str] = &["HOSTNAME", "DISPLAY", "WAYLAND_DISPLAY"];

/// None: `moat run` sandboxes on Linux, and refuses at start where the kernel
/// lacks what it needs, so nothing runs unconfined.
pub fn unavailable() -> Option<String> {
    None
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

/// None: the developer tools' shims that load the active developer
/// directory are macOS's (ADR-147).
pub fn developer_dir() -> Option<std::path::PathBuf> {
    None
}

/// The kernel's Landlock ABI, for the ladder (ADR-082).
#[expect(
    clippy::unnecessary_wraps,
    reason = "one signature on every platform: `None` where there is no Landlock"
)]
pub fn landlock() -> Option<crate::sandbox::landlock::abi::Kernel> {
    Some(abi::kernel())
}

/// Why `moat run` here would restrict the network by port only, for `moat doctor`.
pub fn port_only_network() -> Option<String> {
    netns::doctor_warning()
}

/// Why the agent would get no network of its own here, and how to get one.
pub fn no_network_namespace() -> Option<String> {
    netns::missing()
}

/// Whether bubblewrap can make the Isolated tier here, which `openmoat run`
/// then starts by default (ADR-080).
pub fn isolation() -> Offered {
    match isolate::probe() {
        Ok(_) => Offered::Available,
        Err(why) => Offered::Unavailable(why),
    }
}

/// Whether the system's bubblewrap, which `moat run --isolate` needs, is
/// installed; always `Some` here, where the Lightweight tier covers less of
/// the project than the Isolated one (`tier.rs`).
#[expect(
    clippy::unnecessary_wraps,
    reason = "one signature on every platform: `None` where plain `moat run` has no gap to name"
)]
pub fn bubblewrap() -> Option<bool> {
    Some(isolate::system_bwrap().is_some())
}

/// Whether the system's bubblewrap creates its namespaces, a user namespace
/// among them (`isolate::probe`); `None` where it is not installed.
pub fn bubblewrap_userns() -> Option<std::result::Result<(), String>> {
    isolate::system_bwrap()?;
    Some(isolate::probe().map(|_| ()))
}

/// What `moat doctor` says where `moat run --no-isolate`, or a plain `moat run`
/// that cannot isolate, would grant the project of `ctx` entry by entry (no
/// network namespace, ADR-090): the paths the policy denies there that would
/// stay open to commands. `None` where the namespace's mounts cover them.
pub fn project_open(policy: &Policy, ctx: &EvalContext) -> Option<String> {
    let netns::Network::PortOnly(_) = netns::network() else {
        return None;
    };
    if policy.project_top() == ProjectTop::Writable {
        return Some(super::tier::DOCTOR_TOP_OPEN.to_owned());
    }
    Some(match landlock_entries(policy, ctx, Grants::default()) {
        Ok((_, open)) => super::tier::doctor_line(&open),
        Err(error) => super::tier::doctor_refusal(&format!("{error:#}")),
    })
}

pub use isolate::{inside, isolate};
pub use launch::{NETWORK, restrictions};

/// None: with a network namespace the port is reachable from this machine
/// alone; without one, the run refuses `--listen` once it knows the tier
/// ([`listen_refusal`]).
pub fn listen_refused_here(_port: u16) -> Option<String> {
    None
}

/// None: the tool-shell wrapper (ADR-075) works here.
pub const TOOL_SHELL_GAP: Option<&str> = None;

/// None: no name lookup leaves but through the proxy (ADR-135). The seccomp
/// filter refuses UDP and Unix sockets (no resolver, no `systemd-resolved`
/// or nscd socket), Landlock lets TCP reach the proxy's port alone, and
/// `run/bypass` tests a lookup failing.
pub const LOOKUPS_GAP: Option<&str> = None;

/// `openmoat mcp wrap` starts servers under `openmoat run` by default here.
pub const MCP_SANDBOX_BY_DEFAULT: bool = true;

/// The Isolated tier here is bubblewrap, not a VM (ADR-146 is macOS's).
pub const ISOLATED_IS_VM: bool = false;

/// The terminals this process's standard input, output and error are on, as
/// `/proc` names them (`/dev/pts/3`, `/dev/tty1`); not `/dev/tty` itself.
pub fn terminals() -> Vec<String> {
    use std::os::unix::fs::FileTypeExt as _;

    let mut found = Vec::new();
    for fd in 0..3 {
        let Ok(path) = std::fs::read_link(format!("/proc/self/fd/{fd}")) else {
            continue;
        };
        let path = crate::context::path_string(&path);
        let name = path.strip_prefix("/dev/").unwrap_or_default();
        let named = name
            .strip_prefix("pts/")
            .is_some_and(|n| n != "ptmx" && !n.contains('/'))
            || (name.starts_with("tty") && name != "tty" && !name.contains('/'));
        let device = std::fs::metadata(&path).is_ok_and(|m| m.file_type().is_char_device());
        if named && device && !found.contains(&path) {
            found.push(path);
        }
    }
    found
}

/// Link the wrapper of a tool shell (`tool_shell.rs`) to this binary.
pub fn link_tool_shell(moat: &Path, link: &Path) -> std::io::Result<()> {
    std::os::unix::fs::symlink(moat, link)
}

/// Put the tool command in a Landlock layer of its own (ADR-075). A process in
/// a nested layer cannot read `/proc/<pid>/environ` or `mem` of one in the
/// layer above, whatever the path rules grant, so the command cannot take the
/// token from the agent where a policy grants `/proc`. The layer handles only
/// execution, granted everywhere: it adds the hierarchy and restricts nothing
/// else (each path is still checked by the layers above). No signal scope:
/// a later command must be able to end what an earlier one left running.
pub fn seal_tool_shell() -> Result<()> {
    Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(AccessFs::Execute)?
        .create()?
        .add_rules(path_beneath_rules(["/"], AccessFs::Execute))?
        .restrict_self()
        .context("adding the tool command's Landlock layer")?;
    Ok(())
}

/// Replace this process with `command`, returning only if that failed.
pub fn exec_tool_shell(command: &mut Command) -> std::io::Error {
    std::os::unix::process::CommandExt::exec(command)
}

/// Refuse to start where `rules` would show OpenMoat's state directory `state`
/// to the agent: Landlock cannot deny inside a grant (`crate::sandbox::exposure`).
fn refuse_exposed(state: &Path, rules: &Rules, isolated: bool) -> Result<()> {
    let tmpdir = session_tmpdir();
    match exposure::refusal(state, rules, tmpdir.as_deref(), isolated) {
        Some(why) => bail!("{why}"),
        None => Ok(()),
    }
}

/// Why `--listen` is refused without a network namespace (`why`): Landlock
/// restricts a bind by port only, so the agent's port would be open on every
/// address of this machine, its network included.
fn listen_refusal(port: u16, why: &str) -> String {
    format!(
        "`openmoat run --listen {port}` needs a network of the agent's own, and {why}: Landlock \
         restricts a bind by port only, so port {port} would be reachable from the network, not \
         only from this machine. Install bubblewrap (`apt install bubblewrap`) and allow \
         unprivileged user namespaces"
    )
}

/// The Landlock port rules of `rules`: a connection to the proxy's port, and
/// a bind to `--listen`'s port.
fn net_ports(rules: &Rules) -> impl Iterator<Item = NetPort> {
    let connect = rules
        .connect_port
        .map(|port| NetPort::new(port, AccessNet::ConnectTcp));
    let bind = rules
        .bind_port
        .map(|port| NetPort::new(port, AccessNet::BindTcp));
    connect.into_iter().chain(bind)
}

/// `command`, to start with `rules` and the seccomp filter applied.
fn restricted(rules: &Rules, report: Report, command: Command) -> Result<Confined> {
    // Connections to the proxy's port alone; a bind to `--listen`'s port
    // alone (ADR-108 §7), every other bind refused, as `BindTcp` is handled.
    let ports = net_ports(rules).map(Ok);
    let build = || -> Result<RulesetCreated, RulesetError> {
        Ruleset::default()
            .set_compatibility(CompatLevel::HardRequirement)
            .handle_access(AccessFs::from_all(ABI_REQUIRED))?
            .handle_access(AccessNet::from_all(ABI_REQUIRED))?
            // Where the kernel has them, beside the seccomp filter (ADR-082):
            // abstract Unix sockets and signals outside the sandbox (ABI 6),
            // pathname Unix sockets made outside it (ABI 9), and every UDP
            // bind, connect and send (ABI 10, ADR-108), which no rule below
            // grants: the proxy is TCP, so no UDP is ever allowed.
            .set_compatibility(CompatLevel::BestEffort)
            .scope(Scope::from_all(ABI::V6))?
            .handle_access(AccessFs::ResolveUnix)?
            .handle_access(AccessNet::BindUdp | AccessNet::ConnectSendUdp)?
            .create()?
            .add_rules(path_beneath_rules(
                &rules.read,
                AccessFs::from_read(ABI_REQUIRED),
            ))?
            .add_rules(path_beneath_rules(
                &rules.write,
                AccessFs::from_all(ABI_REQUIRED),
            ))?
            // Listing only: no file is read and nothing is made or removed
            // directly in these (ADR-090).
            .add_rules(path_beneath_rules(&rules.list, AccessFs::ReadDir))?
            .add_rules(ports)
    };
    let ruleset = build().context("`openmoat run` needs Landlock ABI 4 (Linux 6.7 or later)")?;
    let filters = seccomp_filters().context("generating the seccomp filter")?;
    Ok(Confined {
        command,
        report,
        restrict: Some((ruleset, filters)),
        _session: None,
        warning: None,
        project: None,
        top_open: false,
        watch: Vec::new(),
    })
}

/// The filters, applied in order: [`seccomp_filter`], then [`clone3_filter`].
fn seccomp_filters() -> Result<Vec<BpfProgram>> {
    Ok(vec![seccomp_filter()?, clone3_filter()?])
}

/// `clone3()` passes its flags in memory, which a filter cannot read, so it
/// fails with `ENOSYS`, as on a kernel without it: the C libraries then fall
/// back to `clone()`, whose flags [`seccomp_filter`] reads.
fn clone3_filter() -> Result<BpfProgram> {
    let x32 = X32_NAMESPACE_CALLS[2].iter().map(|nr| X32 + nr);
    let calls = [libc::SYS_clone3].into_iter().chain(x32);
    let filter = SeccompFilter::new(
        calls.map(|nr| (nr, Vec::new())).collect(),
        SeccompAction::Allow,
        SeccompAction::Errno(libc::ENOSYS.unsigned_abs()),
        std::env::consts::ARCH.try_into()?,
    )?;
    Ok(filter.try_into()?)
}

/// One rule per flag in `flags`: the call is refused when its first argument
/// has any of them.
fn any_flag(flags: &[u64]) -> Result<Vec<SeccompRule>> {
    flags
        .iter()
        .map(|&flag| {
            let set = SeccompCondition::new(
                0,
                SeccompCmpArgLen::Dword,
                SeccompCmpOp::MaskedEq(flag),
                flag,
            )?;
            Ok(SeccompRule::new(vec![set])?)
        })
        .collect()
}

/// `socket()` only with the values in [`SOCKET_ARGS`], `socketpair()` only
/// with a type in [`SOCKETPAIR_TYPES`], `ioctl()` with none of
/// [`TERMINAL_INPUT`], [`SENDS`] without `MSG_FASTOPEN`, `clone()` and
/// `unshare()` with none of [`CLONE_NAMESPACES`], none of [`DENIED`]: those
/// calls fail with `EPERM`, and every other call is allowed.
fn seccomp_filter() -> Result<BpfProgram> {
    // `socket()` is refused when one argument has none of its values.
    let mut socket = Vec::new();
    for (arg, allowed) in (0..).zip(SOCKET_ARGS) {
        let other = allowed.iter().map(|&value| {
            SeccompCondition::new(arg, SeccompCmpArgLen::Dword, SeccompCmpOp::Ne, value.into())
        });
        socket.push(SeccompRule::new(other.collect::<Result<_, _>>()?)?);
    }
    // `socketpair()` is refused when its type is none of them.
    let other = SOCKETPAIR_TYPES
        .map(|ty| SeccompCondition::new(1, SeccompCmpArgLen::Dword, SeccompCmpOp::Ne, ty.into()));
    let pair = vec![SeccompRule::new(
        other.into_iter().collect::<Result<_, _>>()?,
    )?];
    let x32_pair = X32_SOCKETPAIR.iter().map(|nr| X32 + nr);
    let pairs = [libc::SYS_socketpair].into_iter().chain(x32_pair);
    let pairs = pairs.map(|nr| (nr, pair.clone()));
    // `ioctl()` is refused when its request is one of them.
    let mut terminal = Vec::new();
    for request in TERMINAL_INPUT {
        let request = argument(request).context("an ioctl request out of range")?;
        let equal = SeccompCondition::new(1, SeccompCmpArgLen::Dword, SeccompCmpOp::Eq, request);
        terminal.push(SeccompRule::new(vec![equal?])?);
    }
    let x32_ioctl = X32_IOCTL.iter().map(|nr| X32 + nr);
    let ioctl = [libc::SYS_ioctl].into_iter().chain(x32_ioctl);
    let ioctl = ioctl.map(|nr| (nr, terminal.clone()));
    let x32 = X32_DENIED.iter().map(|nr| X32 + nr);
    let refused = DENIED.into_iter().chain(x32).map(|nr| (nr, Vec::new()));
    // A send is refused when its flags hold `MSG_FASTOPEN`.
    let fast_open = argument(libc::MSG_FASTOPEN).context("MSG_FASTOPEN out of range")?;
    let mut sends = Vec::new();
    let x32_sends = X32_SENDS.iter().map(|&(nr, arg)| (X32 + nr, arg));
    for (nr, arg) in SENDS.into_iter().chain(x32_sends) {
        let masked = SeccompCondition::new(
            arg,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::MaskedEq(fast_open),
            fast_open,
        )?;
        sends.push((nr, vec![SeccompRule::new(vec![masked])?]));
    }
    let clone_rules = any_flag(&CLONE_NAMESPACES)?;
    let mut unshare_flags = CLONE_NAMESPACES.to_vec();
    unshare_flags.push(CLONE_NEWTIME);
    let unshare_rules = any_flag(&unshare_flags)?;
    let [x32_clone, x32_unshare, _] = X32_NAMESPACE_CALLS;
    let clone = [libc::SYS_clone]
        .into_iter()
        .chain(x32_clone.iter().map(|nr| X32 + nr));
    let clone = clone.map(|nr| (nr, clone_rules.clone()));
    let unshare = [libc::SYS_unshare]
        .into_iter()
        .chain(x32_unshare.iter().map(|nr| X32 + nr));
    let unshare = unshare.map(|nr| (nr, unshare_rules.clone()));
    let rules = refused
        .chain(ioctl)
        .chain(sends)
        .chain(clone)
        .chain(unshare)
        .chain(pairs)
        .chain([(libc::SYS_socket, socket)])
        .collect();
    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EPERM.unsigned_abs()),
        std::env::consts::ARCH.try_into()?,
    )?;
    Ok(filter.try_into()?)
}

/// `value` as the filter compares arguments. Generic because libc's `Ioctl` is
/// `c_ulong` with glibc and `c_int` with musl, which `moat` is also built for.
fn argument(value: impl TryInto<u64>) -> Option<u64> {
    value.try_into().ok()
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

    pub fn warning(&self) -> Option<&str> {
        self.warning.as_deref()
    }

    pub fn project_notice(&self) -> Option<&str> {
        self.project.as_deref()
    }

    pub fn project_top_open(&self) -> bool {
        self.top_open
    }

    /// None: no guest here (ADR-146 is macOS's).
    #[expect(
        clippy::unused_self,
        reason = "the method every platform's `Confined` has; macOS's reads itself"
    )]
    pub fn vm_boundary(&self) -> Option<openmoat_core::boundary::VmBoundary> {
        None
    }

    /// The person's own user: the agent account is Windows' (ADR-129).
    #[expect(
        clippy::unused_self,
        reason = "the method every platform's `Confined` has; Windows' reads itself"
    )]
    pub fn agent_account(&self) -> crate::agent_account::RunAs {
        crate::agent_account::RunAs::Person
    }

    /// Start the agent, give the check of its start to `on_launch` (ADR-089)
    /// and wait for it. Under bubblewrap the check comes from `moat isolated`
    /// inside; `None` when bubblewrap ended before it reported.
    pub fn status(
        self,
        on_launch: impl FnOnce(Option<LaunchCheck>) -> Result<()>,
    ) -> Result<ExitStatus> {
        let Self {
            command,
            restrict,
            _session: mut session,
            watch,
            ..
        } = self;
        // Landlock does not check a file opened before its rules apply, and
        // bubblewrap passes every open descriptor on. Here, before the rules:
        // the walk where `close_range` is missing reads `/proc`. Inside
        // bubblewrap (`isolate::inside`) this runs again before the agent.
        super::inherited::close_on_exec()?;
        let Some(restrict) = restrict else {
            let reports = session.as_mut().and_then(isolate::Session::take_reports);
            let reports = reports.context("no socket for the launch report")?;
            return reports.start(command, on_launch);
        };
        let status = launch::restricted(command, restrict, false, on_launch);
        for line in netns::created_during_run(&watch, |path| Path::new(path).exists()) {
            eprintln!("{line}");
        }
        status
    }
}

#[cfg(test)]
mod tests;
