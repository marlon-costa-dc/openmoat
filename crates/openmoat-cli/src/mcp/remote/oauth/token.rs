//! A sign-in's two requests to the authorization server (ADR-137): dynamic
//! client registration (RFC 7591), and the token request (OAuth 2.1 §3.2),
//! for a code or a refresh token. Neither carries the MCP server's token,
//! and an answer's own text is never shown whole: a token endpoint's error is
//! named by its code alone.

use anyhow::{Context as _, Result, bail};
use serde::Deserialize;
use serde_json::json;
use zeroize::Zeroizing;

use super::super::transport::Transport;
use super::SignIn;
use super::metadata::{Issuer, sendable};
use crate::secrets::mint::encode;

/// The form a token request is sent as.
const FORM: &str = "application/x-www-form-urlencoded";

/// What a token endpoint answered.
pub struct Answer {
    pub access_token: Zeroizing<String>,
    pub refresh_token: Option<String>,
    pub expires_at_ms: Option<i64>,
}

#[derive(Deserialize)]
struct RawToken {
    access_token: String,
    token_type: String,
    #[serde(default)]
    expires_in: Option<i64>,
    #[serde(default)]
    refresh_token: Option<String>,
}

impl Drop for RawToken {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.access_token);
        if let Some(refresh) = &mut self.refresh_token {
            zeroize::Zeroize::zeroize(refresh);
        }
    }
}

#[derive(Deserialize)]
struct Registered {
    client_id: String,
    #[serde(default)]
    client_secret: Option<String>,
    #[serde(default)]
    redirect_uris: Option<Vec<String>>,
}

/// Register OpenMoat with `issuer` for `redirect_uri`: its client id, and a
/// secret when the server issues one. The registered redirect URIs, when the
/// answer lists them, must be exactly the one sent.
pub fn register(
    probe: &Transport,
    issuer: &Issuer,
    redirect_uri: &str,
) -> Result<(String, Option<String>)> {
    let Some(registration) = &issuer.registration_endpoint else {
        bail!(
            "{} offers no client registration; give the client id it issued you with \
             `--client-id <id>`",
            issuer.issuer
        );
    };
    let body = json!({
        "client_name": "OpenMoat",
        "redirect_uris": [redirect_uri],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
        "application_type": "native",
    });
    let reply = probe.post(
        &sendable(registration, "registration endpoint")?,
        "application/json",
        body.to_string().as_bytes(),
    )?;
    if !matches!(reply.status, 200 | 201) {
        bail!(
            "{} refused to register OpenMoat (HTTP {}); give the client id it issued you with \
             `--client-id <id>`",
            issuer.issuer,
            reply.status
        );
    }
    let registered: Registered =
        serde_json::from_slice(&reply.body).context("the registration answer is not readable")?;
    if let Some(uris) = &registered.redirect_uris
        && uris.as_slice() != [redirect_uri]
    {
        bail!(
            "{} registered other redirect URIs than OpenMoat's; it was not used",
            issuer.issuer
        );
    }
    if registered.client_id.is_empty() {
        bail!("{} registered no client id", issuer.issuer);
    }
    Ok((
        registered.client_id.clone(),
        registered.client_secret.clone(),
    ))
}

/// One token request to `sign_in`'s token endpoint with `grant`'s fields,
/// the client and the `resource` added.
pub fn exchange(probe: &Transport, sign_in: &SignIn, grant: &[(&str, &str)]) -> Result<Answer> {
    let mut pairs: Vec<(&str, &str)> = grant.to_vec();
    pairs.push(("client_id", sign_in.client_id.as_str()));
    if let Some(secret) = &sign_in.client_secret {
        pairs.push(("client_secret", secret.as_str()));
    }
    pairs.push(("resource", sign_in.resource.as_str()));
    let body = Zeroizing::new(encode::form(&pairs));
    let endpoint = sendable(&sign_in.token_endpoint, "token endpoint")?;
    let reply = probe.post(&endpoint, FORM, body.as_bytes())?;
    if reply.status != 200 {
        let code = serde_json::from_slice::<serde_json::Value>(&reply.body)
            .ok()
            .and_then(|v| v.get("error")?.as_str().map(super::printable));
        bail!(
            "the token endpoint refused (HTTP {}{})",
            reply.status,
            code.map_or_else(String::new, |c| format!(", {c}"))
        );
    }
    read(&reply.body, crate::time::now_ms())
}

/// A token answer `body`, received at `now_ms`, checked: a bearer token of
/// visible ASCII.
pub fn read(body: &[u8], now_ms: i64) -> Result<Answer> {
    let raw: RawToken = serde_json::from_slice(body)
        .map_err(|_| anyhow::Error::msg("the token endpoint's answer is not a token answer"))?;
    if !raw.token_type.eq_ignore_ascii_case("bearer") {
        bail!(
            "the token endpoint issued a {} token, not a bearer token",
            super::printable(&raw.token_type)
        );
    }
    let visible = |t: &str| !t.is_empty() && t.bytes().all(|b| (0x21..=0x7e).contains(&b));
    if !visible(&raw.access_token) || raw.refresh_token.as_deref().is_some_and(|t| !visible(t)) {
        bail!("the token endpoint issued a token OpenMoat cannot send");
    }
    Ok(Answer {
        access_token: Zeroizing::new(raw.access_token.clone()),
        refresh_token: raw.refresh_token.clone(),
        expires_at_ms: raw
            .expires_in
            .filter(|s| *s > 0)
            .map(|s| now_ms.saturating_add(s.saturating_mul(1000))),
    })
}
