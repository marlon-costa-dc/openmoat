//! `openmoat mcp wrap` and `unwrap` for remote servers (ADR-137): what
//! putting OpenMoat's gateway in place of a remote entry checks and keeps.
//!
//! The URL is pinned in the server's record, as `openmoat mcp login` pins
//! it; a server already pinned at another URL is left for the person to move
//! with `openmoat mcp login`. The entry as it was is kept in the record, which
//! no agent may read, and put back by `openmoat mcp unwrap`.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::Path;

use anyhow::Result;

use crate::home::Home;
use crate::mcp::remote::{self, Original, Record};
use crate::mcp::servers::Server;
use crate::mcp::wrap::{Done, remote as gateway};
use crate::render::{Deferred, Named, clean};

/// What wrapping one definition as a remote server comes to.
pub(super) enum Plan {
    /// It is no remote server its host's spec describes.
    NotRemote,
    /// It starts the gateway already.
    Wrapped,
    Wrap(Done),
    /// Named and left as it is.
    Left,
}

/// The plan for `server`; `planned` holds the URL each server name is being
/// wrapped with in this run, so two agents' entries of one name cannot pin
/// two URLs.
pub(super) fn plan(
    home: &Home,
    binary: &Path,
    server: &Server,
    planned: &mut BTreeMap<String, String>,
    out: &mut Deferred,
) -> Result<Plan> {
    if gateway::gateway_url(&server.entry, server.form).is_some() {
        return Ok(Plan::Wrapped);
    }
    let Some(form) = gateway::form_of(server.host) else {
        return Ok(Plan::NotRemote);
    };
    let Some(done) = gateway::gatewayed(
        &server.entry,
        binary,
        &server.name,
        server.host,
        server.form,
        &form,
    ) else {
        return Ok(Plan::NotRemote);
    };
    let left = |out: &mut Deferred, why: &str| -> Result<Plan> {
        writeln!(
            out,
            "! {} ({}) is left as it is: {why}",
            Named(&server.name),
            server.file.display()
        )?;
        Ok(Plan::Left)
    };
    let endpoint = match remote::endpoint(&done.url) {
        Ok(endpoint) => endpoint,
        Err(e) => {
            let why = format!(
                "OpenMoat's gateway does not reach its URL ({}): only `https`, or `http` to \
                 127.0.0.1 or [::1]",
                clean(&format!("{e:#}"))
            );
            return left(out, &why);
        }
    };
    let pinned = match Record::load(home, &server.name)? {
        Some(record) => Some(record.url.clone()),
        None => planned.get(&server.name).cloned(),
    };
    if let Some(pinned) = pinned
        && remote::endpoint(&pinned).ok().as_ref() != Some(&endpoint)
    {
        let why = format!(
            "remote MCP server `{}` is pinned at another URL; if it moved, run `openmoat mcp \
             login {} --url {}` first",
            clean(&server.name),
            clean(&server.name),
            remote::origin(&endpoint)
        );
        return left(out, &why);
    }
    planned.insert(server.name.clone(), done.url.clone());
    if !done.dropped.is_empty() {
        writeln!(
            out,
            "· {}: the gateway does not send its {} on; if the server needs a sign-in, run \
             `openmoat mcp login {} --url {}`",
            Named(&server.name),
            done.dropped.join(", "),
            clean(&server.name),
            remote::origin(&endpoint)
        )?;
    }
    Ok(Plan::Wrap(Done {
        server: server.clone(),
        entry: done.entry,
    }))
}

/// After a person accepted `changes`: pin the URL each accepted definition
/// that starts the gateway names, where it is not the pinned one. A token or
/// sign-in for the old URL is dropped, since it was for another server.
pub(super) fn repin_accepted(
    home: &Home,
    hosts: &[openmoat_hosts::Host],
    changes: &[crate::mcp::Change],
    out: &mut Deferred,
) -> Result<()> {
    for (_, server) in crate::mcp::wrap::user_servers(home, hosts)? {
        if !changes.iter().any(|c| c.id == server.id) {
            continue;
        }
        let (Some(url), Some(name)) = (
            gateway::gateway_url(&server.entry, server.form),
            gateway::gateway_server(&server.entry, server.form),
        ) else {
            continue;
        };
        let Ok(wanted) = remote::endpoint(&url) else {
            continue;
        };
        let record = Record::load(home, &name)?;
        let same = record
            .as_ref()
            .is_some_and(|r| remote::endpoint(&r.url).ok().as_ref() == Some(&wanted));
        if same {
            continue;
        }
        let had_token = record.as_ref().is_some_and(|r| r.token.is_some());
        let mut record = record.unwrap_or_else(|| Record::new(&url));
        record.url.clone_from(&url);
        record.token = None;
        record.sign_in = None;
        record.save(home, &name)?;
        writeln!(
            out,
            "· remote MCP server {} is pinned at {} now{}",
            Named(&name),
            remote::origin(&wanted),
            if had_token {
                format!(
                    "; its token was for the old URL: run `openmoat mcp login {} --url {}`",
                    clean(&name),
                    remote::origin(&wanted)
                )
            } else {
                String::new()
            }
        )?;
    }
    Ok(())
}

/// `server`, a definition starting the gateway, as it was before: the entry
/// its record kept, else the smallest remote entry for its URL.
pub(super) fn restored(home: &Home, server: &Server) -> Option<serde_json::Value> {
    let form = gateway::form_of(server.host)?;
    let name = gateway::gateway_server(&server.entry, server.form)?;
    let record = Record::load(home, &name).ok().flatten();
    let saved = record.as_ref().and_then(|r| {
        r.originals
            .iter()
            .find(|o| is(o, server))
            .map(|o| o.entry.clone())
    });
    gateway::restored(&server.entry, server.form, &form, saved.as_ref())
}

fn is(original: &Original, server: &Server) -> bool {
    original.host == server.host.id()
        && original.file == server.file
        && original.pointer == server.pointer
}

/// Keep, in each server's record, what `done` changed: the entry as it was
/// for a definition now starting the gateway (and its URL pinned), or drop
/// it for one put back.
pub(super) fn keep(home: &Home, done: &[Done], wrapping: bool) -> Result<()> {
    for d in done {
        let (entry, form) = if wrapping {
            (&d.entry, d.server.form)
        } else {
            (&d.server.entry, d.server.form)
        };
        let (Some(url), Some(name)) = (
            gateway::gateway_url(entry, form),
            gateway::gateway_server(entry, form),
        ) else {
            continue;
        };
        let mut record = Record::load(home, &name)?.unwrap_or_else(|| Record::new(&url));
        record.originals.retain(|o| !is(o, &d.server));
        if wrapping {
            record.originals.push(Original {
                host: d.server.host.id().to_owned(),
                file: d.server.file.clone(),
                pointer: d.server.pointer.clone(),
                entry: d.server.entry.clone(),
            });
        }
        record.save(home, &name)?;
    }
    Ok(())
}
