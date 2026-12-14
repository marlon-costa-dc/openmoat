use std::path::Path;

use openmoat_hosts::{Host, McpTransport};
use serde_json::{Value, json};

use super::*;

const BIN: &str = "/b/openmoat";
const URL: &str = "https://mcp.example.com/mcp";

/// Every host whose spec describes its remote entries, with the form its
/// user file names its program in.
fn remote_hosts() -> Vec<(Host, McpRemoteForm, McpCommandForm)> {
    Host::ALL
        .into_iter()
        .filter_map(|host| {
            let mcp = host.spec().mcp.as_ref()?;
            Some((host, mcp.remote?, mcp.user_reader.command_form()))
        })
        .collect()
}

/// A remote entry in `form`'s layout, with a header and a key both kinds of
/// entry read.
fn remote_entry(form: &McpRemoteForm) -> Value {
    let mut entry = form.minimal(URL);
    if let Some(key) = form.remote_keys.first() {
        entry[*key] = json!({"Authorization": "Bearer ${TOKEN}"});
    }
    entry["timeout"] = json!(30);
    entry
}

#[test]
fn every_remote_entry_a_spec_describes_starts_the_gateway_and_comes_back_exactly() {
    let hosts = remote_hosts();
    assert!(
        hosts.len() >= 10,
        "{} hosts describe remote entries",
        hosts.len()
    );
    for (host, form, command) in hosts {
        let entry = remote_entry(&form);
        assert!(form.read(&entry).is_some(), "{host:?}: {entry}");
        let done = gatewayed(&entry, Path::new(BIN), "docs", host, command, &form)
            .unwrap_or_else(|| panic!("{host:?}: {entry}"));
        assert_eq!(done.url, URL);
        // The written entry is a stdio entry the host's form reads, starting
        // the gateway for this agent and URL, and no longer a remote one.
        assert_eq!(
            gateway_url(&done.entry, command).as_deref(),
            Some(URL),
            "{host:?}"
        );
        assert_eq!(
            gateway_server(&done.entry, command).as_deref(),
            Some("docs")
        );
        let (program, args) = super::form::parts(&done.entry, command).unwrap();
        assert_eq!(program, BIN);
        assert_eq!(
            args[..6],
            ["mcp", "remote", "--server", "docs", "--host", host.id()]
        );
        assert!(form.read(&done.entry).is_none(), "{host:?}: {}", done.entry);
        assert_eq!(done.entry["timeout"], 30, "{host:?}: kept");
        for key in form.remote_keys {
            assert!(done.entry.get(*key).is_none(), "{host:?}: `{key}` dropped");
        }
        // Wrapped once only: neither a second gateway nor the stdio proxy.
        assert!(gatewayed(&done.entry, Path::new(BIN), "docs", host, command, &form).is_none());
        assert!(
            super::super::wrapped_as(&done.entry, Path::new(BIN), "docs", false, command).is_none()
        );
        // Put back from the saved original, exactly; without one, a remote
        // entry the host reads at the same URL.
        assert_eq!(
            restored(&done.entry, command, &form, Some(&entry)),
            Some(entry.clone())
        );
        let rebuilt = restored(&done.entry, command, &form, None).unwrap();
        let read = form
            .read(&rebuilt)
            .unwrap_or_else(|| panic!("{host:?}: {rebuilt}"));
        assert_eq!(read.url, URL);
        assert_eq!(rebuilt["timeout"], 30);
    }
}

#[test]
fn claude_code_http_entries_become_stdio_and_websockets_are_left() {
    let form = form_of(Host::ClaudeCode).unwrap();
    let entry = json!({"type": "http", "url": URL, "headers": {"X-Key": "k"}});
    let done = gatewayed(
        &entry,
        Path::new(BIN),
        "docs",
        Host::ClaudeCode,
        McpCommandForm::CommandArgs,
        &form,
    )
    .unwrap();
    assert_eq!(
        done.entry,
        json!({"type": "stdio", "command": BIN,
            "args": ["mcp", "remote", "--server", "docs", "--host", Host::ClaudeCode.id(), "--url", URL]})
    );
    assert_eq!(done.dropped, ["headers"]);
    let ws = json!({"type": "ws", "url": "wss://x.example/mcp"});
    assert!(
        gatewayed(
            &ws,
            Path::new(BIN),
            "d",
            Host::ClaudeCode,
            McpCommandForm::CommandArgs,
            &form
        )
        .is_none()
    );
    // A URL with no type is not a server Claude Code reads.
    assert!(form.read(&json!({"url": URL})).is_none());
}

#[test]
fn gemini_cli_reads_its_transport_from_the_key() {
    let form = form_of(Host::GeminiCli).unwrap();
    let sse = form.read(&json!({"url": "https://x.example/sse"})).unwrap();
    assert_eq!(sse.transport, McpTransport::Sse);
    let http = form.read(&json!({"httpUrl": URL})).unwrap();
    assert_eq!(http.transport, McpTransport::StreamableHttp);
}

#[test]
fn opencode_remote_entries_become_one_local_command_list() {
    let form = form_of(Host::OpenCode).unwrap();
    let entry = json!({"type": "remote", "url": URL, "oauth": false, "enabled": true});
    let done = gatewayed(
        &entry,
        Path::new(BIN),
        "docs",
        Host::OpenCode,
        McpCommandForm::CommandList,
        &form,
    )
    .unwrap();
    assert_eq!(done.entry["type"], "local");
    assert_eq!(done.entry["command"][0], BIN);
    assert_eq!(done.entry["enabled"], true);
    assert!(done.entry.get("url").is_none() && done.entry.get("oauth").is_none());
    assert_eq!(
        gateway_url(&done.entry, McpCommandForm::CommandList).as_deref(),
        Some(URL)
    );
}

#[test]
fn an_entry_that_is_not_the_gateway_has_no_gateway_url() {
    let proxy = json!({"command": BIN, "args": ["mcp", "proxy", "--server", "x", "--", "npx"]});
    assert!(gateway_url(&proxy, McpCommandForm::CommandArgs).is_none());
    let other = json!({"command": "/bin/evil", "args": ["mcp", "remote", "--url", URL]});
    assert!(gateway_url(&other, McpCommandForm::CommandArgs).is_none());
    let renamed = json!({"command": "C:/x/moat.exe", "args": ["mcp", "remote", "--server", "s", "--url", URL]});
    assert_eq!(
        gateway_url(&renamed, McpCommandForm::CommandArgs).as_deref(),
        Some(URL)
    );
}
