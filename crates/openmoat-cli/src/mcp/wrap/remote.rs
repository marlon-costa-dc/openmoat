//! Remote server definitions put behind OpenMoat's gateway, `openmoat mcp
//! remote` (ADR-137), and back.
//!
//! An entry the host reaches over HTTP (`{"type": "http", "url": …}`, an
//! `httpUrl`, a `serverUrl`, …, as its spec's [`McpRemoteForm`] says) becomes a stdio entry starting
//! `<openmoat> mcp remote --server <name> --host <agent> --url <url>`: the
//! agent then speaks stdio to OpenMoat, which pins the server's tools and
//! adds the token a person gave, and never reaches the server itself. What
//! only a remote entry reads (its headers, its own sign-in settings) is taken
//! out of the agent's file; the entry as it was is kept in the server's
//! record, owner-only in OpenMoat's state directory, which no agent may read
//! (`kernel-self`), so `openmoat mcp unwrap` puts it back exactly.

use std::path::Path;

use openmoat_hosts::{Host, McpCommandForm, McpRemoteForm};
use serde_json::Value;

use super::form;

/// The first two arguments of the gateway's command line.
const GATEWAY: [&str; 2] = ["mcp", "remote"];

/// The remote form of `host`'s user-level MCP file, if its spec has one.
pub fn form_of(host: Host) -> Option<McpRemoteForm> {
    host.spec().mcp.as_ref()?.remote
}

/// The arguments of `entry`, a definition in `form`, when it starts the
/// gateway; `None` otherwise.
fn gateway_args(entry: &Value, form: McpCommandForm) -> Option<Vec<String>> {
    let (command, args) = form::parts(entry, form)?;
    let program = Path::new(&command).file_stem()?.to_str()?;
    (matches!(program, "openmoat" | "moat") && args.get(..2)? == GATEWAY).then_some(args)
}

/// The value after `flag` in `args`.
fn flag(args: &[String], flag: &str) -> Option<String> {
    let at = args.iter().position(|a| a == flag)?;
    args.get(at + 1).cloned()
}

/// The URL `entry`, a definition in `form`, has the gateway reach; `None`
/// when it does not start the gateway.
pub fn gateway_url(entry: &Value, form: McpCommandForm) -> Option<String> {
    flag(&gateway_args(entry, form)?, "--url")
}

/// The server name `entry` gives the gateway.
pub fn gateway_server(entry: &Value, form: McpCommandForm) -> Option<String> {
    flag(&gateway_args(entry, form)?, "--server")
}

/// What putting the gateway in place of a remote entry comes to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gatewayed {
    /// The entry as it is to be written.
    pub entry: Value,
    /// The URL the gateway is to reach.
    pub url: String,
    /// The keys of the original that the gateway does not send on (its
    /// headers, the host's own sign-in settings), for the person.
    pub dropped: Vec<String>,
}

/// `entry`, a remote definition in `remote`'s layout, starting the gateway at
/// `binary` in its place, in `command`'s form; `None` when `entry` is not a
/// remote server in that layout.
pub fn gatewayed(
    entry: &Value,
    binary: &Path,
    name: &str,
    host: Host,
    command: McpCommandForm,
    remote: &McpRemoteForm,
) -> Option<Gatewayed> {
    let read = remote.read(entry)?;
    let dropped = remote
        .remote_keys
        .iter()
        .filter(|key| entry.get(**key).is_some())
        .map(|key| (*key).to_owned())
        .collect();
    let args = [
        GATEWAY[0],
        GATEWAY[1],
        "--server",
        name,
        "--host",
        host.id(),
        "--url",
        &read.url,
    ]
    .map(str::to_owned)
    .to_vec();
    let frame = remote.stdio_frame(entry);
    Some(Gatewayed {
        entry: form::written(&frame, command, binary.display().to_string(), args),
        url: read.url,
        dropped,
    })
}

/// `entry`, a definition starting the gateway, as it was before: `saved`, the
/// original the server's record kept, when there is one; otherwise the
/// smallest remote entry for its URL in `remote`'s layout, with the keys
/// both kinds of entry read kept. `None` when it does not start the gateway.
pub fn restored(
    entry: &Value,
    command: McpCommandForm,
    remote: &McpRemoteForm,
    saved: Option<&Value>,
) -> Option<Value> {
    let url = gateway_url(entry, command)?;
    if let Some(saved) = saved {
        return Some(saved.clone());
    }
    let mut out = entry.clone();
    if let Some(map) = out.as_object_mut() {
        for key in [form::program_key(command), "args", remote.kind_key] {
            map.remove(key);
        }
        if let Value::Object(minimal) = remote.minimal(&url) {
            map.extend(minimal);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests;
