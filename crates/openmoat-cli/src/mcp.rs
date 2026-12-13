//! MCP servers (ADR-026).
//!
//! An agent host starts each MCP server from a definition in its configuration
//! (`servers.rs`), outside any sandbox and with the user's permissions. The
//! policy lock pins those definitions (`pins.rs`); while one differs from its pin,
//! or was added since, `moat guard` denies that server's tool calls until a person
//! accepts it (`moat mcp accept`, `moat doctor --accept`). Other servers and other
//! tools are not affected.
//!
//! `moat mcp proxy` (`relay.rs`, `tools.rs`) sits between the host and one stdio
//! server, pins each tool's whole definition on first sight (`tools.rs`), and
//! hides a tool whose definition changed until a person accepts it. `wrap.rs`
//! points a server's definition at the proxy and back. `flow.rs` holds for
//! review a call that carries one server's result into another server's tool
//! that writes or sends (ADR-058).

use std::path::{Path, PathBuf};

use anyhow::Result;
use openmoat_core::rule_id::MCP_SERVER_CHANGED;
use openmoat_core::{Decision, Verdict};
use openmoat_hosts::Host;

use crate::home::Home;
use crate::install::HostConfig;
use crate::integrity::Lock;

pub mod flow;
pub mod outside;
pub mod pins;
pub mod provenance;
pub mod relay;
pub mod remote;
pub mod servers;
pub mod startup;
pub mod status;
pub mod tools;
pub mod wrap;

pub use pins::{Change, Pins};

/// The MCP servers some host provides itself, which no MCP configuration file
/// defines, each with that host ([`openmoat_hosts::HostSpec::builtin_mcp`]).
fn builtin_servers() -> impl Iterator<Item = (Host, &'static str)> {
    Host::EVERY.into_iter().flat_map(|provider| {
        provider
            .spec()
            .builtin_mcp
            .iter()
            .map(move |builtin| (provider, builtin.server))
    })
}

/// The server a host provides itself, and that host, whose name a server
/// named `name` in `host`'s configuration takes: its tools would be named as
/// that server's are, whose listed tools return metadata (ADR-069). `None`
/// when it takes none.
pub fn builtin_name_taken(host: Host, name: &str) -> Option<(Host, &'static str)> {
    builtin_servers().find(|(_, server)| tool_of(host, &format!("mcp__{server}__tool"), name))
}

/// Name each server a host provides itself in `policy`'s
/// `taint.defined_servers` when a definition the lock at `home` pins takes
/// its name, so the built-in metadata exemption does not apply to another
/// program that took it (ADR-069). The real one is provided by its host and
/// no MCP configuration file defines it. A definition no one accepted has its
/// calls denied (`mcp-server-changed`), so none of its results is read; a lock
/// that cannot be read leaves every exemption off.
pub fn mark_defined_servers(home: &Home, policy: &mut openmoat_core::Policy) {
    let path = home.lock_path();
    if !path.exists() {
        // Nothing is pinned, and the guard denies every call without a lock.
        return;
    }
    let taken: Vec<&str> = match Lock::load(&path) {
        Ok(lock) => lock
            .mcp_servers
            .iter()
            .flat_map(|pins| pins.values())
            .filter_map(|pin| {
                let host = pin.host.parse::<Host>().ok()?;
                builtin_name_taken(host, &pin.name).map(|(_, server)| server)
            })
            .collect(),
        Err(_) => builtin_servers().map(|(_, server)| server).collect(),
    };
    if taken.is_empty() {
        return;
    }
    let taint = policy.taint.get_or_insert_with(Default::default);
    for server in taken {
        if !taint.defined_servers.iter().any(|s| s == server) {
            taint.defined_servers.push(server.to_owned());
        }
    }
}

/// The hosts whose OpenMoat hook is installed for `binary`: the ones whose MCP
/// servers are pinned.
pub fn set_up_hosts(home: &Home, binary: &Path) -> Vec<Host> {
    Host::ALL
        .into_iter()
        .filter(|h| HostConfig::for_host(home, *h).is_ok_and(|c| c.set_up(binary)))
        .collect()
}

/// What a review of the MCP server definitions found.
#[derive(Debug, Default)]
pub struct Review {
    /// `false` when the lock predates MCP pinning: nothing is enforced yet.
    pub pinned: bool,
    /// How many definitions the lock pins.
    pub pin_count: usize,
    pub changes: Vec<Change>,
    /// Files that exist but cannot be read or parsed.
    pub unreadable: Vec<(PathBuf, String)>,
}

/// Compare the definitions `hosts` read, for a session in `cwd`, with `lock`.
pub fn review(home: &Home, lock: &Lock, hosts: &[Host], cwd: Option<&Path>) -> Result<Review> {
    let mut sources = Vec::new();
    for host in hosts {
        sources.extend(servers::sources(home, *host, cwd)?);
    }
    let mut scan = servers::scan(&sources);
    provenance::fill(&mut scan, &provenance::Roots::of_user());
    let empty = Pins::new();
    let pins = lock.mcp_servers.as_ref().unwrap_or(&empty);
    Ok(Review {
        pinned: lock.mcp_servers.is_some(),
        pin_count: pins.len(),
        changes: pins::changes(pins, &scan),
        unreadable: scan.unreadable,
    })
}

/// `Some(deny)` when `tool`, an MCP tool call `host` sent from `cwd`, belongs
/// to a server whose definition is not the pinned one. A configuration file
/// that cannot be read hides which server it defines, so it holds back every
/// MCP call of that host. `lock` is the one the guard already read and checked.
pub fn violation(
    home: &Home,
    lock: &Lock,
    host: Host,
    cwd: Option<&Path>,
    tool: &str,
) -> Result<Option<Decision>> {
    if lock.mcp_servers.is_none() {
        return Ok(None);
    }
    let found = review(home, lock, &[host], cwd)?;
    let mut reasons: Vec<String> = found
        .unreadable
        .iter()
        .map(|(path, why)| {
            format!(
                "{} cannot be read ({why}), so OpenMoat cannot tell which MCP servers it starts",
                path.display()
            )
        })
        .collect();
    let mut names = Vec::new();
    for change in found
        .changes
        .iter()
        .filter(|c| c.blocks() && tool_of(host, tool, &c.name))
    {
        reasons.push(change.describe());
        names.push(change.name.clone());
    }
    if reasons.is_empty() {
        return Ok(None);
    }
    let accept = names.first().map_or_else(
        || "fix the file, then run `openmoat mcp accept` in a terminal".to_owned(),
        |name| format!("a person must review it: run `openmoat mcp accept {name}` in a terminal"),
    );
    reasons.push(accept);
    let mut decision = Decision::new(Verdict::Deny);
    decision.rules.push(MCP_SERVER_CHANGED.to_owned());
    decision.reasons = reasons;
    Ok(Some(decision))
}

/// Whether `tool` (the name the adapter recorded) is one of server `name`'s
/// tools as `host` names them (its spec's `McpNames`). Matching too much holds
/// back another server's tools while this one is unaccepted; matching too
/// little would let a changed server run, so every spelling is tried.
pub fn tool_of(host: Host, tool: &str, name: &str) -> bool {
    pins::tool_of(tool, name)
        || host
            .spec()
            .mcp
            .as_ref()
            .is_some_and(|mcp| mcp.tool_names.tool_of(tool, name))
}

/// The one server among `names` that `tool` (as `host` names it) belongs to:
/// the longest name that claims it. `mcp__a__b__x` is a tool of server `a__b`
/// when such a server is known, not of server `a`, whose prefix it also
/// starts with: a decision that exempts or compares servers by name must
/// compare this one, never ask [`tool_of`] of each name on its own.
pub fn owner<'a>(
    host: Host,
    tool: &str,
    names: impl IntoIterator<Item = &'a str>,
) -> Option<&'a str> {
    names
        .into_iter()
        .filter(|name| tool_of(host, tool, name))
        .max_by_key(|name| name.len())
}

/// The names of the MCP servers the policy lock at `home` pins for `host`:
/// every server a configuration file of `host` defines that a person
/// accepted. None when there is no lock or it cannot be read; the guard
/// refuses every call then anyway.
pub fn pinned_names(home: &Home, host: Host) -> Vec<String> {
    let Ok(lock) = Lock::load(&home.lock_path()) else {
        return Vec::new();
    };
    lock.mcp_servers
        .iter()
        .flat_map(|pins| pins.values())
        .filter(|pin| pin.host.parse::<Host>().is_ok_and(|h| h == host))
        .map(|pin| pin.name.clone())
        .collect()
}

/// Whether `hook_name`, the MCP tool name `host`'s hook decided, names tool
/// `tool` of server `server`: the server as the host spells it
/// ([`tool_of`]), then `__<tool>` (or `-<tool>` where the host joins them
/// so), the tool's name as written or with the characters a host replaces in
/// names as `_`.
pub fn names_tool(host: Host, hook_name: &str, server: &str, tool: &str) -> bool {
    if tool.is_empty() || !tool_of(host, hook_name, server) {
        return false;
    }
    let spelled = |keep: fn(char) -> bool| -> String {
        tool.chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || keep(c) {
                    c
                } else {
                    '_'
                }
            })
            .collect()
    };
    let spellings = [
        tool.to_owned(),
        spelled(|c| c == '_' || c == '-'),
        spelled(|c| c == '_'),
    ];
    let joiner = if hook_name.starts_with("mcp__") {
        "__"
    } else {
        "-"
    };
    spellings
        .iter()
        .any(|t| hook_name.ends_with(&format!("{joiner}{t}")))
}

/// Store `changes` as accepted in the lock at `home`. A lock without MCP pins
/// starts them.
pub fn accept(home: &Home, changes: &[Change]) -> Result<()> {
    let path = home.lock_path();
    let mut lock = Lock::load(&path)?;
    let pins = lock.mcp_servers.get_or_insert_with(Pins::new);
    pins::apply(pins, changes);
    lock.save(&path)
}

/// Rewrite the lock at `home` without the values an older version kept in
/// clear in its MCP pins (`pins.rs`); how many it removed. Every definition
/// stays pinned by the digest it had, so nothing is trusted that was not.
pub fn scrub_lock(home: &Home) -> Result<usize> {
    let path = home.lock_path();
    let lock = Lock::load(&path)?;
    let clear = lock.mcp_servers.as_ref().map_or(0, pins::clear_values);
    if clear > 0 {
        lock.save(&path)?;
    }
    Ok(clear)
}

/// Accept the current definitions with `ids`, the ones `moat mcp wrap` or
/// `unwrap` just rewrote. Nothing when the lock does not pin MCP servers yet:
/// pinning only these would hold back every other server.
pub fn accept_ids(
    home: &Home,
    hosts: &[Host],
    ids: &std::collections::BTreeSet<String>,
) -> Result<()> {
    let lock = Lock::load(&home.lock_path())?;
    if lock.mcp_servers.is_none() {
        return Ok(());
    }
    let found = review(home, &lock, hosts, None)?;
    let chosen: Vec<Change> = found
        .changes
        .into_iter()
        .filter(|c| ids.contains(&c.id))
        .collect();
    accept(home, &chosen)
}

/// What [`pin_current`] did.
#[derive(Debug, Default)]
pub struct Pinned {
    /// How many definitions the lock pins now.
    pub count: usize,
    /// New and changed definitions left unpinned for a person to accept.
    pub held: Vec<Change>,
}

/// `moat init`: pin the definitions the set-up hosts read now, keeping pins
/// of project files elsewhere. With `hold`, new and changed definitions are
/// left unpinned and returned instead: pinning them would accept, unseen, a
/// server a cloned project planted in its `.mcp.json`. Pins of removed
/// servers are dropped either way; that starts nothing.
pub fn pin_current(home: &Home, binary: &Path, cwd: Option<&Path>, hold: bool) -> Result<Pinned> {
    pin(home, &set_up_hosts(home, binary), cwd, hold)
}

fn pin(home: &Home, hosts: &[Host], cwd: Option<&Path>, hold_new: bool) -> Result<Pinned> {
    let lock = Lock::load(&home.lock_path())?;
    let found = review(home, &lock, hosts, cwd)?;
    let (held, accepted): (Vec<Change>, Vec<Change>) = found
        .changes
        .into_iter()
        .partition(|change| hold_new && change.blocks());
    accept(home, &accepted)?;
    let count = Lock::load(&home.lock_path())?
        .mcp_servers
        .map_or(0, |p| p.len());
    Ok(Pinned { count, held })
}

#[cfg(test)]
mod tests;
