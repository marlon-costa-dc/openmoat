//! `openmoat mcp login <server> --url <url>`: a person names a remote MCP
//! server for `openmoat mcp remote` (ADR-127) and signs in to it (ADR-137).
//! Its URL is pinned and its token is kept owner-only in OpenMoat's state
//! directory, which the agent cannot read; the agent's configuration gets
//! only the command that starts the gateway. `--forget` removes both.
//!
//! The server's sign-in metadata (RFC 9728) is read first, over `https` (or
//! to a loopback literal an allow rule names) with every address checked.
//! When it names an authorization server, the person signs in through it
//! (OAuth with PKCE, `mcp/remote/oauth.rs`): OpenMoat prints the address to
//! open and waits on `127.0.0.1` for the browser to come back. With
//! `--token`, or for a server with no sign-in metadata, the person types a
//! token instead; with `--no-token` the URL is pinned alone.

use std::io::Write as _;
use std::time::Duration;

use anyhow::{Context as _, Result};
use zeroize::Zeroizing;

use crate::cli::McpLoginArgs;
use crate::exit::Code;
use crate::home::Home;
use crate::mcp::remote::{self, Record, discovery, oauth, transport::Transport};
use crate::render::Deferred;

/// How long reading the sign-in metadata, or one sign-in request, may take.
const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(15);

/// Where the commands are explained.
const DOCS: &str = "docs/USAGE.md \"Remote MCP servers\"";

/// How the person gives the server's token.
enum Way {
    /// No token.
    None,
    /// Typed at the terminal.
    Typed,
    /// Signing in through this authorization server.
    SignIn(String),
}

pub fn run(args: &McpLoginArgs) -> Result<Code> {
    let home = super::person_only("login")?;
    let endpoint = remote::endpoint(&args.url).with_context(|| {
        format!(
            "for example `openmoat mcp login {} --url https://mcp.example.com/mcp` ({DOCS})",
            args.server
        )
    })?;
    if args.forget {
        return forget(&home, args);
    }
    let policy = home.load_policy()?;
    let ctx = crate::context::eval_context(&home, None, None)?;
    let probe = Transport::new(
        endpoint.clone(),
        None,
        &policy,
        ctx,
        Box::new(openmoat_proxy::SystemResolver),
        DISCOVERY_TIMEOUT,
    )?;
    let mut out = Deferred::default();
    let way = if args.no_token {
        Way::None
    } else if args.token || !discovery::readable(&endpoint) {
        Way::Typed
    } else {
        match oauth::metadata::protected_resource(&probe, &endpoint) {
            Ok(metadata) => {
                if let Some(issuer) = metadata.authorization_servers.first() {
                    writeln!(
                        out,
                        "{} issues tokens through: {}",
                        remote::origin(&endpoint),
                        metadata.authorization_servers.join(", ")
                    )?;
                    Way::SignIn(issuer.clone())
                } else {
                    writeln!(
                        out,
                        "{} names no authorization server",
                        remote::origin(&endpoint)
                    )?;
                    Way::Typed
                }
            }
            Err(e) => {
                writeln!(out, "its sign-in metadata could not be read: {e:#}")?;
                Way::Typed
            }
        }
    };
    let how = match &way {
        Way::None => ", with no token".to_owned(),
        Way::Typed => ", adding the token you type to each request".to_owned(),
        Way::SignIn(issuer) => format!(
            ", adding the token you sign in for at {issuer} to each request (and renewing it there)"
        ),
    };
    writeln!(
        out,
        "OpenMoat will reach `{}` only at {}{how}; the agent never holds the token.",
        args.server,
        remote::origin(&endpoint),
    )?;
    if !super::super::edit::confirm(&mut out, "Pin it? [y/N] ")? {
        writeln!(out, "nothing was pinned")?;
        out.finish()?;
        return Ok(Code::Ok);
    }
    // Pinning a server lets the agent's calls reach it: the gate asks (ADR-117).
    let pass = crate::gate::pass(&home, "openmoat mcp login")?;
    let (token, sign_in) = match way {
        Way::None => (None, None),
        Way::Typed => {
            let typed = crate::terminal::read_secret(&format!(
                "Token for `{}` (hidden; empty for a server without sign-in): ",
                args.server
            ))?;
            let typed = Zeroizing::new(typed.trim().to_owned());
            ((!typed.is_empty()).then(|| typed.to_string()), None)
        }
        Way::SignIn(_) => {
            let options = oauth::Options {
                client_id: args.client_id.as_deref(),
                scope: args.scope.as_deref(),
                wait: oauth::BROWSER_WAIT,
            };
            let mut show = |url: &str| -> Result<()> {
                writeln!(
                    out,
                    "Open this address in your browser and sign in; OpenMoat waits up to {} \
                     minutes on 127.0.0.1 for the answer:\n  {}",
                    oauth::BROWSER_WAIT.as_secs() / 60,
                    crate::render::clean(url)
                )?;
                out.flush()?;
                Ok(())
            };
            let grant = oauth::sign_in(&probe, &endpoint, &args.url, &options, &mut show)?;
            writeln!(out, "✔ signed in through {}", grant.sign_in.issuer)?;
            (Some(grant.access_token.to_string()), Some(grant.sign_in))
        }
    };
    let mut record = Record::load(&home, &args.server)?.unwrap_or_else(|| Record::new(&args.url));
    record.url.clone_from(&args.url);
    record.token = token;
    record.sign_in = sign_in;
    record.save(&home, &args.server)?;
    pass.record(
        &home,
        &format!("pinned remote MCP server {}", args.server),
        &[remote::origin(&endpoint)],
    );
    writeln!(
        out,
        "Pinned. `openmoat mcp wrap {}` points the agents' entries for it at the gateway, or set \
         one by hand:\n  {{\"command\": \"openmoat\", \"args\": [\"mcp\", \"remote\", \
         \"--server\", \"{}\", \"--url\", \"{}\"]}}\nUndo with `openmoat mcp login {} --url {} \
         --forget` ({DOCS}).",
        args.server, args.server, args.url, args.server, args.url
    )?;
    out.finish()?;
    Ok(Code::Ok)
}

/// Remove the server's token and sign-in; the record itself too, unless an
/// agent's entry still starts the gateway for it, whose original it keeps
/// for `openmoat mcp unwrap`.
fn forget(home: &Home, args: &McpLoginArgs) -> Result<Code> {
    let mut out = Deferred::default();
    let path = remote::path(home, &args.server);
    match Record::load(home, &args.server)? {
        None => writeln!(out, "no remote MCP server `{}` was named", args.server)?,
        Some(mut record) if !record.originals.is_empty() => {
            record.token = None;
            record.sign_in = None;
            record.save(home, &args.server)?;
            writeln!(
                out,
                "forgot the token of remote MCP server `{}`; an agent's entry still starts the \
                 gateway for it, so its URL stays pinned until `openmoat mcp unwrap {}`",
                args.server, args.server
            )?;
        }
        Some(_) => {
            std::fs::remove_file(&path).with_context(|| format!("removing {}", path.display()))?;
            writeln!(out, "forgot remote MCP server `{}`", args.server)?;
        }
    }
    out.finish()?;
    Ok(Code::Ok)
}
