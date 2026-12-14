//! Reading a sign-in's two metadata documents (ADR-137): the server's
//! protected resource metadata (RFC 9728), then its authorization server's
//! (RFC 8414, or `OpenID` Connect Discovery), in the order MCP's
//! "Authorization Server Discovery" lists their well-known places. Each
//! document is checked before anything in it is used.

use anyhow::{Context as _, Result, bail};
use openmoat_proxy::Endpoint;
use serde::Deserialize;

use super::super::discovery::{self, Metadata};
use super::super::transport::Transport;

/// An issuer: an authorization server's metadata, checked.
pub type Issuer = AuthServer;

/// An authorization server's metadata, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthServer {
    /// Its issuer identifier, exactly as the document gives it and as it was
    /// looked for.
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub registration_endpoint: Option<String>,
    pub scopes_supported: Vec<String>,
    /// `authorization_response_iss_parameter_supported` (RFC 9207 §3).
    pub sends_iss: bool,
}

#[derive(Deserialize)]
struct Raw {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    #[serde(default)]
    registration_endpoint: Option<String>,
    #[serde(default)]
    scopes_supported: Vec<String>,
    #[serde(default)]
    response_types_supported: Option<Vec<String>>,
    #[serde(default)]
    code_challenge_methods_supported: Vec<String>,
    #[serde(default)]
    authorization_response_iss_parameter_supported: bool,
}

/// The protected resource metadata of `server`: at its path, then at its
/// origin's root; a place that has none (`404`) is passed over.
pub fn protected_resource(probe: &Transport, server: &Endpoint) -> Result<Metadata> {
    for place in discovery::candidates(server)? {
        let reply = probe.get(&place)?;
        match reply.status {
            200 => return discovery::check(server, &reply.body),
            404 => {}
            status => bail!("the sign-in metadata answered HTTP {status}"),
        }
    }
    bail!(
        "{} publishes no sign-in metadata (RFC 9728); give its token with `openmoat mcp login \
         <server> --url <url> --token`",
        super::super::origin(server)
    )
}

/// The well-known places of `issuer`'s metadata, in MCP's order.
pub fn places(issuer: &Endpoint) -> Vec<Endpoint> {
    let path = issuer.path.split('?').next().unwrap_or("/");
    let path = path.trim_end_matches('/');
    let at = |p: String| Endpoint {
        path: p,
        ..issuer.clone()
    };
    if path.is_empty() {
        vec![
            at("/.well-known/oauth-authorization-server".to_owned()),
            at("/.well-known/openid-configuration".to_owned()),
        ]
    } else {
        vec![
            at(format!("/.well-known/oauth-authorization-server{path}")),
            at(format!("/.well-known/openid-configuration{path}")),
            at(format!("{path}/.well-known/openid-configuration")),
        ]
    }
}

/// The metadata of authorization server `issuer` (a URL the protected
/// resource named), checked.
pub fn authorization_server(probe: &Transport, issuer: &str) -> Result<Issuer> {
    let endpoint = sendable(issuer, "authorization server")?;
    for place in places(&endpoint) {
        let reply = probe.get(&place)?;
        match reply.status {
            200 => return check(issuer, &reply.body),
            400..=499 => {}
            status => bail!("the authorization server's metadata answered HTTP {status}"),
        }
    }
    bail!("{issuer} publishes no authorization server metadata (RFC 8414)")
}

/// `body`, the metadata looked for under `issuer`, checked: its `issuer` is
/// exactly `issuer` (RFC 8414 §3.3; otherwise it must not be used), it offers
/// the authorization code flow with PKCE `S256`, and every endpoint is a URL
/// OpenMoat would send to.
pub fn check(issuer: &str, body: &[u8]) -> Result<Issuer> {
    let raw: Raw = serde_json::from_slice(body)
        .context("the authorization server's metadata is not readable")?;
    if raw.issuer != issuer {
        bail!(
            "the metadata found for {issuer} names another issuer ({}); it was not used",
            super::printable(&raw.issuer)
        );
    }
    if !raw
        .code_challenge_methods_supported
        .iter()
        .any(|m| m == "S256")
    {
        bail!("{issuer} does not offer PKCE with S256, which MCP's sign-in requires");
    }
    if raw
        .response_types_supported
        .as_ref()
        .is_some_and(|types| !types.iter().any(|t| t == "code"))
    {
        bail!("{issuer} does not offer the authorization code flow");
    }
    sendable(&raw.authorization_endpoint, "authorization endpoint")?;
    sendable(&raw.token_endpoint, "token endpoint")?;
    if let Some(registration) = &raw.registration_endpoint {
        sendable(registration, "registration endpoint")?;
    }
    Ok(Issuer {
        issuer: raw.issuer,
        authorization_endpoint: raw.authorization_endpoint,
        token_endpoint: raw.token_endpoint,
        registration_endpoint: raw.registration_endpoint,
        scopes_supported: raw.scopes_supported,
        sends_iss: raw.authorization_response_iss_parameter_supported,
    })
}

/// `url` as an endpoint OpenMoat sends to: the remote server's own checks
/// (no credentials, no fragment, no address in an unusual notation), over
/// `https` unless to a loopback literal.
pub fn sendable(url: &str, what: &str) -> Result<Endpoint> {
    let endpoint = super::super::endpoint(url)
        .with_context(|| format!("the {what} is not a URL OpenMoat sends to"))?;
    if !discovery::readable(&endpoint) {
        bail!(
            "the {what} {} is not https",
            super::super::origin(&endpoint)
        );
    }
    Ok(endpoint)
}
