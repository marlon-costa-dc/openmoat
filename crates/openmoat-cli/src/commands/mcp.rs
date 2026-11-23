//! `moat mcp accept | proxy | wrap | unwrap` (ADR-026).
//!
//! `accept`, `wrap` and `unwrap` are a person's commands, like `moat trust`: they
//! need a terminal and an intact lock, and the default policy denies them to
//! agents. `proxy` is what an agent host starts in place of a wrapped server.

use std::collections::BTreeSet;
use std::io::Write as _;
use std::path::Path;

use anyhow::{Result, bail};
use openmoat_hosts::Host;

use crate::cli::{McpAcceptArgs, McpUnwrapArgs, McpWrapArgs};
use crate::exit::Code;
use crate::home::Home;
use crate::install::Recorded;
use crate::integrity::{self, Lock};
use crate::mcp::tools::{self, ToolPins};
use crate::mcp::wrap::{self, Done};
use crate::mcp::{self, Change};
use crate::render::{Deferred, Named, clean};

mod applied;
mod gate;
mod login;
mod proxy;
mod remote;
mod remote_wrap;

pub(super) use applied::Applied;
pub use login::run as login;
pub use proxy::run as proxy;
pub use remote::run as remote;

fn person_only(command: &str) -> Result<Home> {
    crate::terminal::refuse_agent(&format!("openmoat mcp {command}"))?;
    let control_plane = crate::installer::authorized_for(&format!("openmoat mcp {command}"));
    if !crate::terminal::interactive() && !control_plane {
        bail!(
            "`openmoat mcp {command}` must be run by a person in a terminal, not from a hook or script"
        );
    }
    let home = Home::locate()?;
    integrity::refuse_drift(&home, &format!("run `openmoat mcp {command}`"))?;
    Ok(home)
}

pub fn accept(args: &McpAcceptArgs) -> Result<Code> {
    let home = person_only("accept")?;
    let binary = crate::install::hook_binary()?;
    let mut out = Deferred::default();
    if !review_and_accept(&home, &binary, args.server.as_deref(), &mut out)? {
        let scope = args
            .server
            .as_ref()
            .map_or_else(String::new, |s| format!(" for `{s}`"));
        writeln!(
            out,
            "nothing to accept{scope}: every MCP server and tool matches what was accepted"
        )?;
    }
    out.finish()?;
    Ok(Code::Ok)
}

/// Show every pending MCP change (definitions, and tools `moat mcp proxy` holds),
/// limited to `server` when given, ask, and accept them on yes. `false` when
/// nothing was pending.
pub(super) fn review_and_accept(
    home: &Home,
    binary: &Path,
    server: Option<&str>,
    out: &mut Deferred,
) -> Result<bool> {
    let lock = Lock::load(&home.lock_path())?;
    let cwd = std::env::current_dir().ok();
    let hosts = mcp::set_up_hosts(home, binary);
    let found = mcp::review(home, &lock, &hosts, cwd.as_deref())?;
    for (path, why) in &found.unreadable {
        writeln!(
            out,
            "! cannot read {}: {why}; fix it, then run this again",
            path.display()
        )?;
    }
    let wanted = |name: &str| server.is_none_or(|s| s == name);
    let changes: Vec<Change> = found
        .changes
        .into_iter()
        .filter(|c| wanted(&c.name))
        .collect();
    let mut held: Vec<(std::path::PathBuf, ToolPins)> = tools::all(home)?
        .into_iter()
        .filter(|(_, p)| p.held_count() > 0 && wanted(&p.server))
        .collect();
    if changes.is_empty() && held.is_empty() {
        return Ok(false);
    }
    if !found.pinned {
        writeln!(
            out,
            "OpenMoat has not pinned the agents' MCP servers yet; accepting pins these:"
        )?;
    }
    for change in &changes {
        writeln!(out, "{}", change.describe())?;
        let taken = change
            .accept
            .is_some()
            .then(|| change.host.parse::<Host>().ok())
            .flatten()
            .and_then(|host| mcp::builtin_name_taken(host, &change.name));
        if let Some((provider, _)) = taken {
            writeln!(
                out,
                "! {} is the name of an MCP server {} provides itself; this server is another \
                 program, so all its results mark the session untrusted, the lists that server \
                 returns too",
                Named(&change.name),
                provider.display_name()
            )?;
        }
    }
    for (_, pins) in &held {
        for text in pins.describe_held() {
            write!(out, "{text}")?;
        }
    }
    let control_plane = crate::installer::authorized_for("openmoat mcp accept");
    if !control_plane && !super::edit::confirm(out, "Accept these changes? [y/N] ")? {
        writeln!(
            out,
            "nothing was accepted; the changed servers' and tools' calls stay refused"
        )?;
        return Ok(true);
    }
    // Accepting lets a changed server's or held tool's calls run: the gate asks
    // (ADR-117).
    let pass = crate::gate::pass(home, "openmoat mcp accept")?;
    mcp::accept(home, &changes)?;
    remote_wrap::repin_accepted(home, &hosts, &changes, out)?;
    let mut count = 0;
    for (path, pins) in &mut held {
        count += pins.held_count();
        pins.accept_held();
        pins.save(path)?;
    }
    let mut accepted: Vec<String> = changes
        .iter()
        .map(|c| format!("server {} ({})", c.id, c.host))
        .collect();
    accepted.extend(
        held.iter()
            .map(|(_, p)| format!("held tools of {}", p.server)),
    );
    pass.record(home, "MCP servers and tools accepted", &accepted);
    writeln!(
        out,
        "✔ accepted {} server definition(s) and {count} held tool(s), instructions, prompts or resources",
        changes.len()
    )?;
    // A server just added starts unchecked each time the agent starts it:
    // offer to run it through OpenMoat, Enter for yes (ADR-102).
    let added: Vec<String> = changes
        .iter()
        .filter(|c| matches!(c.kind, mcp::pins::Kind::Added))
        .map(|c| c.id.clone())
        .collect();
    if !added.is_empty() && !control_plane {
        super::init::mcp::ask_and_wrap(home, binary, &hosts, Some(&added), out)?;
    }
    Ok(true)
}

pub fn wrap(args: &McpWrapArgs) -> Result<Code> {
    let home = person_only("wrap")?;
    let binary = crate::install::hook_binary()?;
    let mut out = Deferred::default();
    let hosts = mcp::set_up_hosts(&home, &binary);
    let applied = wrap_servers(
        &home,
        &binary,
        &hosts,
        &args.servers,
        args.sandbox_choice(),
        args.dry_run,
        &mut out,
    )?;
    if applied.total() == 0 {
        writeln!(out, "· no stdio MCP server to wrap")?;
    }
    out.finish()?;
    Ok(applied.code(&args.servers))
}

/// What [`wrap_plan`] found to write.
pub(super) struct WrapPlan {
    pub(super) edits: Vec<(crate::mcp::servers::Source, Done)>,
    /// The servers named and left as they are.
    pub(super) left: usize,
}

/// Wrap the stdio servers named in `names` (all when empty) in the user
/// configuration of `hosts`; returns how many. `moat init --mcp-proxy` uses it.
/// `sandbox` is the person's choice: `None` starts a newly wrapped server in
/// `moat run`'s sandbox wherever that can sandbox, and leaves a wrapped one as
/// it is; `Some` also switches a wrapped one (ADR-049). The count includes the
/// servers in a file OpenMoat does not rewrite, which are named with what to
/// set by hand: one such file must not stop the others.
pub(super) fn wrap_servers(
    home: &Home,
    binary: &Path,
    hosts: &[Host],
    names: &[String],
    sandbox: Option<bool>,
    dry_run: bool,
    out: &mut Deferred,
) -> Result<Applied> {
    let WrapPlan { mut edits, left } = wrap_plan(home, binary, hosts, names, sandbox, out)?;
    let by_hand = drop_what_cannot_be_rewritten(&mut edits, out)?;
    let done = apply_wrap(home, hosts, &edits, sandbox, dry_run, out)?;
    Ok(Applied {
        done,
        by_hand,
        left,
    })
}

/// Take out the servers in files OpenMoat deliberately does not rewrite,
/// saying what to set by hand; how many. A file that cannot be read or
/// parsed, or no longer holds a server, fails the command.
pub(super) fn drop_what_cannot_be_rewritten(
    edits: &mut Vec<(crate::mcp::servers::Source, Done)>,
    out: &mut Deferred,
) -> Result<usize> {
    let before = edits.len();
    for preview in wrap::preview(edits)? {
        if let Err(why) = preview.change {
            writeln!(out, "! mcp servers      {why}")?;
            edits.retain(|(source, _)| source.path != preview.path);
        }
    }
    Ok(before - edits.len())
}

/// What wrapping the stdio servers in `names` (all when empty) of `hosts`
/// would write; a definition with a change nobody accepted, or one OpenMoat
/// cannot put behind the proxy, is named and left.
pub(super) fn wrap_plan(
    home: &Home,
    binary: &Path,
    hosts: &[Host],
    names: &[String],
    sandbox: Option<bool>,
    out: &mut Deferred,
) -> Result<WrapPlan> {
    let pending = pending_ids(home, hosts)?;
    let new_sandbox = sandbox.unwrap_or_else(super::run::mcp_sandbox_default);
    let mut edits = Vec::new();
    let mut left = 0;
    let servers = wrap::user_servers(home, hosts)?;
    left += unknown_names(&servers, names, "wrap", out)?;
    let mut planned = std::collections::BTreeMap::new();
    for (source, server) in servers {
        if !names.is_empty() && !names.contains(&server.name) {
            continue;
        }
        // A remote server goes behind `openmoat mcp remote` (ADR-137).
        match remote_wrap::plan(home, binary, &server, &mut planned, out)? {
            remote_wrap::Plan::NotRemote => {}
            remote_wrap::Plan::Wrapped => continue,
            remote_wrap::Plan::Wrap(done) if !pending.contains(&server.id) => {
                edits.push((source, done));
                continue;
            }
            plan => {
                if matches!(plan, remote_wrap::Plan::Wrap(_)) {
                    skipped(out, &server.name)?;
                }
                left += 1;
                continue;
            }
        }
        let form = server.form;
        let entry = wrap::wrapped_as(&server.entry, binary, &server.name, new_sandbox, form)
            .or_else(|| sandbox.and_then(|on| wrap::with_sandbox(&server.entry, form, on)));
        // The proxy takes only the hook decisions of the agent whose file
        // starts it; a definition wrapped before `--host` existed gets it now.
        let host = server.host;
        let entry = match entry {
            Some(entry) => Some(wrap::with_host(&entry, form, host).unwrap_or(entry)),
            None => wrap::with_host(&server.entry, form, host),
        };
        let Some(entry) = entry else {
            let why = wrap::not_wrappable(&server.entry, form).or_else(|| {
                // Asked for by name, not wrapped already, and nothing to
                // wrap: a remote server, or one naming no program.
                (!names.is_empty() && wrap::sandboxed(&server.entry, form).is_none())
                    .then_some("it runs no local command, so there is nothing to wrap")
            });
            if let Some(why) = why {
                writeln!(
                    out,
                    "! {} ({}) is left as it is: {why}",
                    Named(&server.name),
                    server.file.display()
                )?;
                left += 1;
            }
            continue;
        };
        if pending.contains(&server.id) {
            skipped(out, &server.name)?;
            left += 1;
            continue;
        }
        edits.push((source, Done { server, entry }));
    }
    Ok(WrapPlan { edits, left })
}

/// Name each of `names` that is no server of `servers` (a typo, or a server
/// of a project's file, which `moat mcp {verb}` does not change); how many.
fn unknown_names(
    servers: &[(crate::mcp::servers::Source, crate::mcp::servers::Server)],
    names: &[String],
    verb: &str,
    out: &mut Deferred,
) -> Result<usize> {
    let mut unknown = 0;
    for name in names {
        if servers.iter().any(|(_, s)| &s.name == name) {
            continue;
        }
        writeln!(
            out,
            "! {} is no MCP server in the agents' own files, so there is nothing to {verb}",
            Named(name)
        )?;
        unknown += 1;
    }
    Ok(unknown)
}

/// Write `edits` from [`wrap_plan`] and say what they mean; how many.
pub(super) fn apply_wrap(
    home: &Home,
    hosts: &[Host],
    edits: &[(crate::mcp::servers::Source, Done)],
    sandbox: Option<bool>,
    dry_run: bool,
    out: &mut Deferred,
) -> Result<usize> {
    // Why the servers start unconfined: no sandbox here, or (no flag given)
    // a tier `mcp wrap` does not choose by default (Windows, ADR-115).
    let unavailable = super::run::unavailable().or_else(|| {
        sandbox
            .is_none()
            .then(super::run::mcp_sandbox_off)
            .flatten()
    });
    let done = finish_edits(home, hosts, edits, dry_run, true, out)?;
    let unavailable = unavailable.filter(|_| sandbox.is_none_or(|on| on));
    sandbox_note(edits, unavailable.as_deref(), out)?;
    first_sight_note(home, edits, out)?;
    Ok(done)
}

/// One line naming the servers just written to start without the sandbox,
/// with why (`unavailable`, unless the person chose `--no-sandbox`), and,
/// when the sandbox was asked for where `moat run` cannot sandbox, why they
/// will not start.
fn sandbox_note(
    edits: &[(crate::mcp::servers::Source, Done)],
    unavailable: Option<&str>,
    out: &mut Deferred,
) -> Result<()> {
    let names = |on: bool| -> Vec<String> {
        edits
            .iter()
            .filter(|(_, d)| wrap::sandboxed(&d.entry, d.server.form) == Some(on))
            .map(|(_, d)| Named(&d.server.name).to_string())
            .collect()
    };
    let (unconfined, confined) = (names(false), names(true));
    if !unconfined.is_empty() {
        let why =
            unavailable.map_or_else(|| " (--no-sandbox)".to_owned(), |why| format!(": {why}"));
        writeln!(
            out,
            "! {} run without `openmoat run`'s sandbox, with your permissions{why}",
            unconfined.join(", ")
        )?;
    }
    if let (Some(why), false) = (unavailable, confined.is_empty()) {
        writeln!(
            out,
            "! {} cannot start in `openmoat run`'s sandbox here ({why}); run \
             `openmoat mcp wrap --no-sandbox` to start them unconfined",
            confined.join(", ")
        )?;
    }
    Ok(())
}

/// One line on what a wrapped server with no tool pins yet does first: the
/// proxy holds every tool it lists until a person accepts them (ADR-032).
fn first_sight_note(
    home: &Home,
    edits: &[(crate::mcp::servers::Source, Done)],
    out: &mut Deferred,
) -> Result<()> {
    if home
        .load_policy()
        .is_ok_and(|policy| policy.trust_mcp_first_sight())
    {
        return Ok(());
    }
    let new: BTreeSet<&str> = edits
        .iter()
        .map(|(_, done)| done.server.name.as_str())
        .filter(|name| !tools::path(home, name).exists())
        .collect();
    if new.is_empty() {
        return Ok(());
    }
    let names: Vec<String> = new.iter().map(|n| Named(n).to_string()).collect();
    writeln!(
        out,
        "· the tools of {} wait for `openmoat mcp accept <server>` after the server's first start",
        names.join(", ")
    )?;
    Ok(())
}

pub fn unwrap(args: &McpUnwrapArgs) -> Result<Code> {
    let home = person_only("unwrap")?;
    // A server unwrapped starts without OpenMoat's pins on its tools: the gate
    // asks (ADR-117).
    let pass = crate::gate::pass(&home, "openmoat mcp unwrap")?;
    let binary = crate::install::hook_binary()?;
    let mut out = Deferred::default();
    let hosts = mcp::set_up_hosts(&home, &binary);
    let applied = unwrap_servers(&home, &hosts, &args.servers, &mut out)?;
    if applied.total() == 0 {
        writeln!(out, "· no wrapped MCP server to unwrap")?;
    } else {
        pass.record(&home, "MCP servers unwrapped", &args.servers);
    }
    out.finish()?;
    Ok(applied.code(&args.servers))
}

/// Unwrap the servers named in `names`, or every one `hosts.json` records as
/// wrapped when empty; returns how many. `moat uninstall` uses it.
pub(super) fn unwrap_servers(
    home: &Home,
    hosts: &[Host],
    names: &[String],
    out: &mut Deferred,
) -> Result<Applied> {
    let recorded = Recorded::load(home)?;
    let pending = pending_ids(home, hosts)?;
    let mut edits = Vec::new();
    let mut left = 0;
    let servers = wrap::user_servers(home, hosts)?;
    left += unknown_names(&servers, names, "unwrap", out)?;
    for (source, server) in servers {
        let chosen = if names.is_empty() {
            recorded
                .mcp_wrapped
                .iter()
                .any(|w| w.file == server.file && w.pointer == server.pointer)
        } else {
            names.contains(&server.name)
        };
        let entry = wrap::unwrapped(&server.entry, server.form)
            .or_else(|| remote_wrap::restored(home, &server));
        let Some(entry) = entry.filter(|_| chosen) else {
            continue;
        };
        if pending.contains(&server.id) {
            skipped(out, &server.name)?;
            left += 1;
            continue;
        }
        edits.push((source, Done { server, entry }));
    }
    let by_hand = drop_what_cannot_be_rewritten(&mut edits, out)?;
    let done = finish_edits(home, hosts, &edits, false, false, out)?;
    Ok(Applied {
        done,
        by_hand,
        left,
    })
}

fn skipped(out: &mut Deferred, name: &str) -> Result<()> {
    writeln!(
        out,
        "! skipped {}: its definition changed since it was accepted; \
         run `openmoat mcp accept {}` first",
        Named(name),
        clean(name)
    )?;
    Ok(())
}

/// Ids of definitions with a change nobody accepted: rewriting one and
/// re-pinning it would accept that change unseen.
fn pending_ids(home: &Home, hosts: &[Host]) -> Result<BTreeSet<String>> {
    let path = home.lock_path();
    if !path.is_file() {
        return Ok(BTreeSet::new());
    }
    let lock = Lock::load(&path)?;
    if lock.mcp_servers.is_none() {
        return Ok(BTreeSet::new());
    }
    let found = mcp::review(home, &lock, hosts, None)?;
    Ok(found.changes.into_iter().map(|c| c.id).collect())
}

/// Write `edits`, record them and re-pin exactly what they changed: the
/// definitions, `hosts.json` (the record and the backups) and any edited file
/// the lock pins whole.
fn finish_edits(
    home: &Home,
    hosts: &[Host],
    edits: &[(crate::mcp::servers::Source, Done)],
    dry_run: bool,
    wrapping: bool,
    out: &mut Deferred,
) -> Result<usize> {
    if edits.is_empty() {
        return Ok(0);
    }
    wrap::write(home, edits, dry_run)?;
    let verb = match (dry_run, wrapping) {
        (true, _) => "would wrap",
        (false, true) => "✔ wrapped",
        (false, false) => "✔ unwrapped",
    };
    for (_, done) in edits {
        writeln!(
            out,
            "{verb} {} in {}",
            Named(&done.server.name),
            done.server.file.display()
        )?;
    }
    if dry_run {
        return Ok(edits.len());
    }
    let done: Vec<Done> = edits.iter().map(|(_, d)| d.clone()).collect();
    wrap::record(home, &done, wrapping)?;
    remote_wrap::keep(home, &done, wrapping)?;
    if home.lock_path().is_file() {
        // Without this, the change to the pinned `hosts.json` is drift that
        // denies every tool call (`kernel-integrity`).
        let lock = Lock::load(&home.lock_path())?;
        let mut rewritten = vec![home.hosts_path()];
        rewritten.extend(
            edits
                .iter()
                .map(|(source, _)| source.path.clone())
                .filter(|path| lock.pins(path)),
        );
        integrity::unpin(home, &[], &rewritten)?;
        let ids: BTreeSet<String> = done.iter().map(|d| d.server.id.clone()).collect();
        mcp::accept_ids(home, hosts, &ids)?;
    }
    Ok(edits.len())
}

#[cfg(test)]
mod tests;
