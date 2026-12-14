//! Signing in to a remote MCP server for a person: MCP's authorization
//! (2026-07-28 revision), OAuth 2.1's authorization code flow (ADR-137).
//!
//! 1. The server's protected resource metadata (RFC 9728, `discovery.rs`)
//!    names its authorization servers; the first is used.
//! 2. That server's metadata is read from the well-known places MCP lists
//!    (RFC 8414, then `OpenID` Connect Discovery), and its `issuer` must be
//!    exactly the one it was looked for under; it must offer PKCE with
//!    `S256`.
//! 3. The client is the id a person gives, or one the server registers for
//!    OpenMoat (RFC 7591 dynamic registration, where it offers it), whose
//!    redirect URI must come back exactly as sent.
//! 4. The person opens the authorization URL OpenMoat prints; the browser
//!    comes back to a listener on `127.0.0.1` at a port the system picked,
//!    for one response with this sign-in's `state`, then closed
//!    (`loopback.rs`). Its `iss` is checked against the recorded issuer
//!    (RFC 9207) before the code goes anywhere.
//! 5. The code, the PKCE verifier and the `resource` (RFC 8707: the server's
//!    URL) go to the token endpoint; the token is kept as `openmoat mcp
//!    login` keeps a typed one, with what renewing it needs.
//!
//! Every URL is fetched through the transport's checks: `https` (or `http`
//! to a loopback literal an allow rule names), every address the name
//! resolves to checked by the egress proxy's connect, no redirect followed.
//! A renewal (`refresh`) uses only what the person's sign-in recorded: the
//! token endpoint, the client and the resource, so a server cannot move it.

use std::time::Duration;

use anyhow::{Result, bail};
use openmoat_proxy::Endpoint;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::loopback::{self, Listener};
use super::transport::Transport;
use crate::secrets::mint::encode;

pub mod metadata;
pub mod token;

#[cfg(test)]
mod tests;

/// How long the person has to finish signing in in their browser.
pub const BROWSER_WAIT: Duration = Duration::from_mins(5);

/// What renewing a token needs, as the person's sign-in recorded it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignIn {
    /// The authorization server, as its validated metadata names itself.
    pub issuer: String,
    pub token_endpoint: String,
    pub client_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    /// When the access token stops working, in milliseconds since the epoch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<i64>,
    /// The `resource` the token was asked for: the server's URL.
    pub resource: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
}

impl Drop for SignIn {
    fn drop(&mut self) {
        for secret in [&mut self.client_secret, &mut self.refresh_token]
            .into_iter()
            .flatten()
        {
            zeroize::Zeroize::zeroize(secret);
        }
    }
}

impl std::fmt::Debug for SignIn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignIn")
            .field("issuer", &self.issuer)
            .field("token_endpoint", &self.token_endpoint)
            .field("client_id", &self.client_id)
            .field("refresh_token", &self.refresh_token.as_ref().map(|_| "…"))
            .field("expires_at_ms", &self.expires_at_ms)
            .finish_non_exhaustive()
    }
}

/// A finished sign-in: the access token and how to renew it.
pub struct Grant {
    pub access_token: Zeroizing<String>,
    pub sign_in: SignIn,
}

impl std::fmt::Debug for Grant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Grant")
            .field("access_token", &"…")
            .field("sign_in", &self.sign_in)
            .finish()
    }
}

/// A PKCE pair (RFC 7636): the verifier kept here, the challenge sent.
pub struct Pkce {
    pub verifier: Zeroizing<String>,
    pub challenge: String,
}

impl Pkce {
    /// A pair from 32 random bytes: a 43-character verifier and its `S256`
    /// challenge, `BASE64URL(SHA256(verifier))`.
    pub fn new() -> Result<Self> {
        Ok(Self::from_verifier(&random(32)?))
    }

    pub fn from_verifier(verifier: &str) -> Self {
        use sha2::Digest as _;
        let digest = sha2::Sha256::digest(verifier.as_bytes());
        Self {
            verifier: Zeroizing::new(verifier.to_owned()),
            challenge: encode::base64url(&digest),
        }
    }
}

/// `n` random bytes, URL-safe base64.
pub fn random(n: usize) -> Result<String> {
    let mut bytes = Zeroizing::new(vec![0u8; n]);
    getrandom::fill(&mut bytes).map_err(|e| anyhow::Error::msg(e.to_string()))?;
    Ok(encode::base64url(&bytes))
}

/// What a person brings to a sign-in.
pub struct Options<'a> {
    /// The client id the authorization server issued them, if any.
    pub client_id: Option<&'a str>,
    /// The scope to ask for, over the one the server's metadata names.
    pub scope: Option<&'a str>,
    /// How long to wait for the browser.
    pub wait: Duration,
}

/// Sign in to the server at `server` (whose URL the person gave as `url`):
/// `show` gets the authorization URL for the person to open.
pub fn sign_in(
    probe: &Transport,
    server: &Endpoint,
    url: &str,
    options: &Options<'_>,
    show: &mut dyn FnMut(&str) -> Result<()>,
) -> Result<Grant> {
    let resource_metadata = metadata::protected_resource(probe, server)?;
    let Some(issuer) = resource_metadata.authorization_servers.first() else {
        bail!("{} names no authorization server", super::origin(server));
    };
    let issuer_metadata = metadata::authorization_server(probe, issuer)?;
    let listener = Listener::bind()?;
    let redirect_uri = listener.redirect_uri.clone();
    let (client_id, client_secret) = match options.client_id {
        Some(id) => (id.to_owned(), None),
        None => token::register(probe, &issuer_metadata, &redirect_uri)?,
    };
    let resource = canonical(url);
    let scope = options.scope.map(ToOwned::to_owned).or_else(|| {
        let mut scopes = resource_metadata.scopes_supported.clone();
        // A refresh token, where the server offers one (MCP "Refresh Tokens").
        if issuer_metadata
            .scopes_supported
            .iter()
            .any(|s| s == "offline_access")
            && !scopes.iter().any(|s| s == "offline_access")
        {
            scopes.push("offline_access".to_owned());
        }
        (!scopes.is_empty()).then(|| scopes.join(" "))
    });
    let pkce = Pkce::new()?;
    let state = random(16)?;
    let mut query = vec![
        ("response_type", "code"),
        ("client_id", client_id.as_str()),
        ("redirect_uri", redirect_uri.as_str()),
        ("code_challenge", pkce.challenge.as_str()),
        ("code_challenge_method", "S256"),
        ("state", state.as_str()),
        ("resource", resource.as_str()),
    ];
    if let Some(scope) = &scope {
        query.push(("scope", scope.as_str()));
    }
    let endpoint = &issuer_metadata.authorization_endpoint;
    let separator = if endpoint.contains('?') { '&' } else { '?' };
    show(&format!("{endpoint}{separator}{}", encode::form(&query)))?;
    let params = listener.wait(&state, options.wait)?;
    issuer_matches(&issuer_metadata, &params)?;
    if let Some(error) = loopback::value(&params, "error") {
        bail!(
            "the authorization server refused the sign-in: {}",
            printable(error)
        );
    }
    let Some(code) = loopback::value(&params, "code") else {
        bail!("the authorization server's answer carries no code");
    };
    let code = Zeroizing::new(code.to_owned());
    let mut sign_in = SignIn {
        issuer: issuer_metadata.issuer.clone(),
        token_endpoint: issuer_metadata.token_endpoint.clone(),
        client_id,
        client_secret,
        refresh_token: None,
        expires_at_ms: None,
        resource,
        scope,
    };
    let answer = token::exchange(
        probe,
        &sign_in,
        &[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", redirect_uri.as_str()),
            ("code_verifier", pkce.verifier.as_str()),
        ],
    )?;
    sign_in.refresh_token.clone_from(&answer.refresh_token);
    sign_in.expires_at_ms = answer.expires_at_ms;
    Ok(Grant {
        access_token: answer.access_token,
        sign_in,
    })
}

/// A new access token for `sign_in`, with no person: the refresh grant to the
/// token endpoint and for the resource the person's sign-in recorded. A new
/// refresh token, when the server rotates it, replaces the old one.
pub fn refresh(probe: &Transport, sign_in: &mut SignIn) -> Result<Zeroizing<String>> {
    let Some(refresh_token) = sign_in.refresh_token.clone().map(Zeroizing::new) else {
        bail!("the sign-in has no refresh token; a person runs `openmoat mcp login` again");
    };
    let answer = token::exchange(
        probe,
        sign_in,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token.as_str()),
        ],
    )?;
    if let Some(rotated) = answer.refresh_token.clone() {
        sign_in.refresh_token = Some(rotated);
    }
    sign_in.expires_at_ms = answer.expires_at_ms;
    Ok(answer.access_token)
}

/// RFC 9207 §2.4 as MCP's table applies it: an `iss` in the answer must be
/// the recorded issuer, compared as strings; with none, only a server that
/// says it sends one is refused. On a mismatch nothing of the answer (its
/// error included) is acted on or shown.
pub fn issuer_matches(issuer: &metadata::Issuer, params: &loopback::Params) -> Result<()> {
    match (loopback::value(params, "iss"), issuer.sends_iss) {
        (Some(iss), _) if iss != issuer.issuer => bail!(
            "the answer came from another authorization server than {}; it was not used",
            issuer.issuer
        ),
        (None, true) => bail!(
            "{} says it names itself in its answers, and this one does not; it was not used",
            issuer.issuer
        ),
        _ => Ok(()),
    }
}

/// The server's URL as MCP's `resource` (its "canonical URI"): scheme and
/// host in lowercase, no fragment, no trailing `/` alone.
pub fn canonical(url: &str) -> String {
    let (scheme, rest) = url.split_once("://").unwrap_or(("https", url));
    let (authority, path) = rest
        .find(['/', '?'])
        .map_or((rest, ""), |at| (&rest[..at], &rest[at..]));
    let path = path.split('#').next().unwrap_or("");
    let path = if path == "/" { "" } else { path };
    format!(
        "{}://{}{path}",
        scheme.to_ascii_lowercase(),
        authority.to_ascii_lowercase()
    )
}

/// `text` from a server, shortened and with only printable characters.
pub fn printable(text: &str) -> String {
    let clean: String = text.chars().filter(|c| !c.is_control()).take(80).collect();
    crate::render::clean(&clean).into_owned()
}
