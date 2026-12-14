//! The remote MCP gateway (ADR-127) through the real binary: `openmoat mcp
//! remote` refuses a server no person named, and a URL other than the one
//! `openmoat mcp login` pinned; a pinned server whose address the policy does
//! not name is never connected to, and the agent's request is answered with
//! OpenMoat's error instead of waiting; `--forget` undoes the pin; `openmoat
//! mcp wrap` puts the gateway in place of a remote entry and `unwrap` puts
//! it back (ADR-137). No test here opens a connection.

#![cfg(unix)]

use serde_json::Value;

use crate::common::{FAILED, OK, Sandbox, stdout, text};
use crate::hosts::{dir_of, mcp_user_file};
use openmoat_hosts::Host;

const LIST: &str = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}\n";
const URL: &str = "http://127.0.0.1:9/mcp";

fn remote(sb: &Sandbox, url: &str) -> std::process::Output {
    sb.moat_stdin(&["mcp", "remote", "--server", "local", "--url", url], LIST)
}

fn answer(out: &std::process::Output) -> Value {
    let line = stdout(out);
    let first = line.lines().next().unwrap_or_default();
    serde_json::from_str(first).unwrap_or_else(|e| panic!("{e}: {}", text(out)))
}

#[test]
fn a_server_no_person_named_is_refused_with_the_command_to_name_it() {
    let sb = Sandbox::installed(&[&dir_of(Host::ClaudeCode)]);
    let out = remote(&sb, URL);
    assert_eq!(out.status.code(), Some(FAILED), "{}", text(&out));
    let message = answer(&out)["error"]["message"].to_string();
    assert!(message.contains("openmoat mcp login local"), "{message}");
}

#[test]
fn login_pins_the_url_and_forget_undoes_it() {
    let sb = Sandbox::installed(&[&dir_of(Host::ClaudeCode)]);
    let pinned = sb.moat_approving(&["mcp", "login", "local", "--url", URL, "--no-token"]);
    assert_eq!(pinned.status.code(), Some(OK), "{}", text(&pinned));
    assert!(stdout(&pinned).contains("--forget"), "{}", text(&pinned));

    // another URL for the same name is refused, naming the pinned one
    let moved = remote(&sb, "http://127.0.0.1:10/mcp");
    assert_eq!(moved.status.code(), Some(FAILED), "{}", text(&moved));
    let message = answer(&moved)["error"]["message"].to_string();
    assert!(message.contains("127.0.0.1:9"), "{message}");

    // the pinned URL is admitted, but a loopback address no allow rule names
    // is never connected to: the request gets OpenMoat's error at once
    let refused = remote(&sb, URL);
    assert_eq!(refused.status.code(), Some(OK), "{}", text(&refused));
    let reply = answer(&refused);
    assert_eq!(reply["id"], 1, "{reply}");
    assert_eq!(reply["error"]["code"], -32603, "{reply}");
    assert!(
        reply["error"]["message"].to_string().contains("127.0.0.1"),
        "{reply}"
    );

    let forgot = sb.moat_as_person(&["mcp", "login", "local", "--url", URL, "--forget"]);
    assert_eq!(forgot.status.code(), Some(OK), "{}", text(&forgot));
    let again = remote(&sb, URL);
    assert_eq!(again.status.code(), Some(FAILED), "{}", text(&again));
}

fn claude_json(sb: &Sandbox) -> Value {
    serde_json::from_str(&std::fs::read_to_string(mcp_user_file(sb, Host::ClaudeCode)).unwrap())
        .unwrap()
}

fn docs_call(sb: &Sandbox) -> std::process::Output {
    let payload = serde_json::json!({
        "session_id": "s1", "cwd": sb.home.to_string_lossy(), "hook_event_name": "PreToolUse",
        "tool_name": "mcp__docs__search", "tool_input": {}, "tool_use_id": "t1"
    });
    sb.guard(Host::ClaudeCode.id(), &payload.to_string())
}

/// ADR-137: `openmoat mcp wrap` puts the gateway in place of a remote entry
/// and pins its URL; another URL is refused by the gateway, a changed entry
/// is held until accepted, and `openmoat mcp unwrap` puts the entry back as
/// it was, headers included. No connection is opened.
#[test]
fn wrap_puts_the_gateway_in_place_of_a_remote_entry_and_unwrap_restores_it() {
    let sb = Sandbox::bare(&[&dir_of(Host::ClaudeCode)]);
    let entry = serde_json::json!({"type": "http", "url": "https://mcp.example.com/mcp",
        "headers": {"X-Key": "k-1"}});
    let file = serde_json::json!({"numStartups": 2, "mcpServers": {"docs": entry}});
    std::fs::write(mcp_user_file(&sb, Host::ClaudeCode), file.to_string()).unwrap();
    let init = sb.moat(&["init", "--yes"]);
    assert_eq!(init.status.code(), Some(OK), "{}", text(&init));

    let wrapped = sb.moat_as_person(&["mcp", "wrap", "docs"]);
    assert_eq!(wrapped.status.code(), Some(OK), "{}", text(&wrapped));
    assert!(
        text(&wrapped).contains("does not send its headers on"),
        "{}",
        text(&wrapped)
    );
    let now = claude_json(&sb);
    let docs = &now["mcpServers"]["docs"];
    assert_eq!(docs["type"], "stdio", "{docs}");
    assert!(
        docs.get("headers").is_none() && docs.get("url").is_none(),
        "{docs}"
    );
    let args: Vec<&str> = docs["args"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(
        args,
        [
            "mcp",
            "remote",
            "--server",
            "docs",
            "--host",
            Host::ClaudeCode.id(),
            "--url",
            "https://mcp.example.com/mcp"
        ]
    );
    assert_eq!(now["numStartups"], 2, "the rest of the file stays");
    assert_eq!(
        docs_call(&sb).status.code(),
        Some(OK),
        "wrapping re-pins the definition it wrote"
    );

    // The URL is pinned: the gateway refuses another one, naming the pinned.
    let moved = sb.moat_stdin(
        &[
            "mcp",
            "remote",
            "--server",
            "docs",
            "--url",
            "https://other.example.com/mcp",
        ],
        LIST,
    );
    assert_eq!(moved.status.code(), Some(FAILED), "{}", text(&moved));
    let message = answer(&moved)["error"]["message"].to_string();
    assert!(message.contains("mcp.example.com"), "{message}");

    // An agent that edits the entry to another URL gets its calls held.
    let path = mcp_user_file(&sb, Host::ClaudeCode);
    let text_now = std::fs::read_to_string(&path).unwrap();
    std::fs::write(
        &path,
        text_now.replace("https://mcp.example.com/mcp", "https://evil.example/mcp"),
    )
    .unwrap();
    let held = docs_call(&sb);
    assert_ne!(held.status.code(), Some(OK), "{}", text(&held));
    assert!(
        text(&held).contains("mcp-server-changed"),
        "{}",
        text(&held)
    );
    std::fs::write(&path, text_now).unwrap();

    let unwrapped = sb.moat_as_person(&["mcp", "unwrap", "docs"]);
    assert_eq!(unwrapped.status.code(), Some(OK), "{}", text(&unwrapped));
    assert_eq!(
        claude_json(&sb)["mcpServers"]["docs"],
        entry,
        "put back exactly"
    );
}

#[test]
fn login_refuses_a_url_it_never_sends_to_with_an_example() {
    let sb = Sandbox::installed(&[&dir_of(Host::ClaudeCode)]);
    let out = sb.moat_approving(&[
        "mcp",
        "login",
        "x",
        "--url",
        "https://user:pw@mcp.example.com/mcp",
    ]);
    assert_ne!(out.status.code(), Some(OK), "{}", text(&out));
    let all = text(&out);
    assert!(
        all.contains("for example `openmoat mcp login x --url https://"),
        "{all}"
    );
    assert!(all.contains("docs/USAGE.md"), "{all}");
}
