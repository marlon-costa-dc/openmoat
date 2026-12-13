//! Applying a wrap plan and the notes `openmoat mcp wrap` and `unwrap` print
//! about the servers they were asked for.

use std::collections::BTreeSet;
use std::io::Write as _;

use anyhow::Result;

use crate::home::Home;
use crate::mcp::tools;
use crate::mcp::wrap::{self, Done};
use crate::render::{Deferred, Named};
use openmoat_hosts::Host;

/// Name each of `names` that is no server of `servers` (a typo, or a server
/// of a project's file, which `moat mcp {verb}` does not change); how many.
pub(super) fn unknown_names(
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
pub(in crate::commands) fn apply_wrap(
    home: &Home,
    hosts: &[Host],
    edits: &[(crate::mcp::servers::Source, Done)],
    sandbox: Option<bool>,
    dry_run: bool,
    out: &mut Deferred,
) -> Result<usize> {
    // Why the servers start unconfined: no sandbox here, or (no flag given)
    // a tier `mcp wrap` does not choose by default (Windows, ADR-115).
    let unavailable = crate::commands::run::unavailable().or_else(|| {
        sandbox
            .is_none()
            .then(crate::commands::run::mcp_sandbox_off)
            .flatten()
    });
    let done = super::finish_edits(home, hosts, edits, dry_run, true, out)?;
    let unavailable = unavailable.filter(|_| sandbox.is_none_or(|on| on));
    sandbox_note(edits, unavailable.as_deref(), out)?;
    first_sight_note(home, edits, out)?;
    Ok(done)
}

/// One line naming the servers just written to start without the sandbox,
/// with why (`unavailable`, unless the person chose `--no-sandbox`), and,
/// when the sandbox was asked for where `moat run` cannot sandbox, why they
/// will not start.
pub(super) fn sandbox_note(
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
pub(super) fn first_sight_note(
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
