//! Where a remote MCP server says its tokens come from (OAuth 2.0 Protected
//! Resource Metadata, RFC 9728, which MCP's authorization uses), read for the
//! person running `openmoat mcp login` (ADR-127 §3).
//!
//! It names the authorization servers, for the person and for the OAuth
//! sign-in (`oauth.rs`, ADR-137). The metadata is fetched from the server's
//! own origin (at its path, then at the origin's root, as MCP's authorization
//! spec orders them), over `https` or plain `http` to a loopback literal an
//! allow rule names with its port, through the same address checks as every
//! request, with no redirect followed; its `resource` must be the server it
//! was asked about or a path above it on the same origin, and an
//! authorization server must be a URL OpenMoat would send to. Anything else
//! is refused and named.

use anyhow::{Result, bail};
use openmoat_proxy::{Endpoint, Scheme};
use serde::Deserialize;

use super::transport::Reply;

/// The metadata document's path, put between the origin and the server's path
/// (RFC 9728 §3.1).
const WELL_KNOWN: &str = "/.well-known/oauth-protected-resource";

/// The parts of a protected resource's metadata OpenMoat reads.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Metadata {
    /// The resource the document is about.
    pub resource: String,
    /// The authorization servers that issue its tokens.
    #[serde(default)]
    pub authorization_servers: Vec<String>,
    /// The scopes basic use needs, the scope a sign-in asks for when the
    /// server named none.
    #[serde(default)]
    pub scopes_supported: Vec<String>,
}

/// What an answer asking for a sign-in tells the person.
pub fn sign_in_needed(reply: &Reply) -> String {
    let named = reply
        .header("www-authenticate")
        .and_then(resource_metadata)
        .map(|url| match super::endpoint(&url) {
            Ok(e) => format!(" (its sign-in is described at {})", super::origin(&e)),
            Err(_) => String::new(),
        })
        .unwrap_or_default();
    format!(
        "the server asks for a sign-in (HTTP {}){named}; a person gives OpenMoat a token with \
         `openmoat mcp login <server> --url <url>`",
        reply.status
    )
}

/// The `resource_metadata` parameter of a `WWW-Authenticate: Bearer …`
/// challenge (RFC 9728 §5.1), if it names one.
pub fn resource_metadata(challenge: &str) -> Option<String> {
    let rest = challenge.trim_start();
    let params = rest
        .get(..6)
        .filter(|s| s.eq_ignore_ascii_case("bearer"))
        .map(|_| &rest[6..])?;
    for part in split_params(params) {
        let (name, value) = part.split_once('=')?;
        if name.trim().eq_ignore_ascii_case("resource_metadata") {
            let value = value.trim();
            let value = value
                .strip_prefix('"')
                .and_then(|v| v.strip_suffix('"'))
                .unwrap_or(value);
            return Some(value.to_owned());
        }
    }
    None
}

/// The parameters of a challenge, split at commas outside quotes.
fn split_params(params: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let (mut start, mut quoted) = (0, false);
    for (at, c) in params.char_indices() {
        match c {
            '"' => quoted = !quoted,
            ',' if !quoted => {
                out.push(params[start..at].trim());
                start = at + 1;
            }
            _ => {}
        }
    }
    out.push(params[start..].trim());
    out.into_iter().filter(|p| !p.is_empty()).collect()
}

/// Whether metadata may be read from `endpoint`: `https`, or plain `http` to a
/// loopback literal, which the connect reaches only when an allow rule names
/// it with its port (a person's own server).
pub fn readable(endpoint: &Endpoint) -> bool {
    endpoint.scheme == Scheme::Https
        || endpoint
            .host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// The metadata document of the server at `server` (RFC 9728 §3.1): on its
/// own origin, at its path.
pub fn well_known(server: &Endpoint) -> Result<Endpoint> {
    if !readable(server) {
        bail!("sign-in metadata is read only over https");
    }
    let path = server.path.split('?').next().unwrap_or("/");
    let path = path.trim_end_matches('/');
    Ok(Endpoint {
        path: format!("{WELL_KNOWN}{path}"),
        ..server.clone()
    })
}

/// Where the metadata of `server` is looked for, in MCP's order: at its path,
/// then at its origin's root.
pub fn candidates(server: &Endpoint) -> Result<Vec<Endpoint>> {
    let at_path = well_known(server)?;
    let root = Endpoint {
        path: WELL_KNOWN.to_owned(),
        ..server.clone()
    };
    Ok(if at_path.path == root.path {
        vec![at_path]
    } else {
        vec![at_path, root]
    })
}

/// `body`, the metadata of `server`, checked: its `resource` names `server`,
/// or a path above it on the same origin (a document at the origin's root
/// about the whole origin), and every authorization server is a URL OpenMoat
/// would send to, over `https` unless it is a loopback literal.
pub fn check(server: &Endpoint, body: &[u8]) -> Result<Metadata> {
    let metadata: Metadata = serde_json::from_slice(body)
        .map_err(|e| anyhow::Error::msg(format!("the sign-in metadata is not readable: {e}")))?;
    let resource = super::endpoint(&metadata.resource)?;
    let path = |e: &Endpoint| {
        e.path
            .split('?')
            .next()
            .unwrap_or("/")
            .trim_end_matches('/')
            .to_owned()
    };
    let (above, below) = (path(&resource), path(server));
    let covers = below == above || below.starts_with(&format!("{above}/"));
    if super::origin(&resource) != super::origin(server) || !covers {
        bail!(
            "the sign-in metadata is about {}, not this server ({})",
            super::origin(&resource),
            super::origin(server)
        );
    }
    for issuer in &metadata.authorization_servers {
        let endpoint = super::endpoint(issuer)?;
        if !readable(&endpoint) {
            bail!(
                "authorization server {} is not https",
                super::origin(&endpoint)
            );
        }
    }
    Ok(metadata)
}
