//! One remote MCP server over Streamable HTTP: each message the relay passed
//! on is one `POST`, and the server's answer (one JSON message, or a stream
//! of events, handed on as each arrives) comes back as the messages the
//! relay then checks (ADR-127, ADR-137). A server that answers the first
//! `POST` as only the older HTTP+SSE transport (2024-11-05) would is reached
//! over that transport instead (`legacy.rs`), as MCP's backward-compatibility
//! rules describe.
//!
//! What crosses the network is OpenMoat's own request: the agent's bytes are
//! the JSON body the relay already checked, and every header is written
//! here from that body and the record a person made (`Authorization`,
//! `MCP-Protocol-Version`, `Mcp-Session-Id`, and for MCP 2026-07-28 `Mcp-Method`
//! and `Mcp-Name`). No response header reaches the agent.
//!
//! Every connection goes through the egress proxy's own connect
//! ([`openmoat_proxy::connect`]): the name is resolved once, every address is
//! checked, and the connection is made to one of exactly those addresses, so a
//! name cannot be pointed at a local or metadata service between the check
//! and the connection. No redirect is followed. `https` is verified against
//! the system's roots.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use openmoat_core::{CompiledPolicy, EvalContext, Policy};
use openmoat_proxy::{Endpoint, Resolve, Scheme};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde_json::Value;
use zeroize::Zeroizing;

pub use super::http::{Flow, OnEvent, Reply};
use super::http::{read_reply, request_head};
use super::legacy;
use super::sse::Kind;

/// How long connecting may take.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// The MCP revision whose requests name their method and target in headers.
const REVISION_2026: &str = "2026-07-28";

/// A new token for the server, when the one in use was refused: renewing an
/// OAuth sign-in (ADR-137).
pub type Renew = Box<dyn Fn() -> Result<Zeroizing<String>> + Send + Sync>;
/// Where messages go that the server sends on its own (the older transport's
/// stream): the relay's side, as server output.
pub type Listen = Box<dyn Fn(String) + Send + Sync>;

/// The connection settings of one remote server, shared by every request.
pub struct Transport {
    pub(super) endpoint: Endpoint,
    token: Mutex<Option<Zeroizing<String>>>,
    tls: Arc<ClientConfig>,
    addresses: Policy,
    ctx: EvalContext,
    resolver: Box<dyn Resolve>,
    timeout: Duration,
    session: Mutex<Option<String>>,
    version: Mutex<Option<String>>,
    renew: Option<Renew>,
    renewing: Mutex<()>,
    pub(super) listen: Option<Listen>,
    pub(super) legacy: Mutex<Option<Arc<legacy::Stream>>>,
}

impl Transport {
    /// A transport to `endpoint` adding `token`, whose addresses `policy`'s
    /// address rules decide ([`openmoat_proxy::address_policy`]).
    pub fn new(
        endpoint: Endpoint,
        token: Option<Zeroizing<String>>,
        policy: &Policy,
        ctx: EvalContext,
        resolver: Box<dyn Resolve>,
        timeout: Duration,
    ) -> Result<Self> {
        Ok(Self {
            endpoint,
            token: Mutex::new(token),
            tls: tls_config()?,
            addresses: openmoat_proxy::address_policy(policy),
            ctx,
            resolver,
            timeout,
            session: Mutex::new(None),
            version: Mutex::new(None),
            renew: None,
            renewing: Mutex::new(()),
            listen: None,
            legacy: Mutex::new(None),
        })
    }

    /// The same transport renewing its token with `renew` when the server
    /// refuses it.
    #[must_use]
    pub fn renewing_with(mut self, renew: Renew) -> Self {
        self.renew = Some(renew);
        self
    }

    /// The same transport handing messages the server sends on its own to
    /// `listen`.
    #[must_use]
    pub fn listening(mut self, listen: Listen) -> Self {
        self.listen = Some(listen);
        self
    }

    /// The token in use, for a request to the server's own origin.
    pub(super) fn bearer(&self) -> Option<String> {
        lock(&self.token)
            .as_ref()
            .map(|t| format!("Bearer {}", t.as_str()))
    }

    /// Send `message` and collect what the server answered it with.
    #[cfg(test)]
    pub fn send(self: &Arc<Self>, message: &str) -> Result<Vec<String>> {
        let mut out = Vec::new();
        self.send_each(message, &mut |m| out.push(m))?;
        Ok(out)
    }

    /// Send `message`, one line the relay passed on, handing each message the
    /// server answers with to `emit` as it arrives (none for a notification).
    pub fn send_each(self: &Arc<Self>, message: &str, emit: &mut dyn FnMut(String)) -> Result<()> {
        if let Some(stream) = lock(&self.legacy).clone() {
            return legacy::send(self, &stream, message);
        }
        let reply = self.post_message(message, emit, true)?;
        match reply.status {
            200..=299 => Ok(()),
            300..=399 => bail!("the server answered with a redirect, which OpenMoat never follows"),
            401 | 403 => bail!("{}", super::discovery::sign_in_needed(&reply)),
            404 if self.session().is_some() => {
                *lock(&self.session) = None;
                bail!("the server ended the session; the agent must connect again")
            }
            // MCP's backward compatibility: a `POST` refused this way, with no
            // modern JSON-RPC error, is a server of the older transport.
            400 | 404 | 405 if !modern_error(&reply.body) => {
                let stream = legacy::open(self)?;
                *lock(&self.legacy) = Some(Arc::clone(&stream));
                legacy::send(self, &stream, message)
            }
            status => bail!("the server answered HTTP {status}"),
        }
    }

    /// One `POST` of `message`; with `retry`, a token the server refuses is
    /// renewed once and the request sent again.
    fn post_message(
        &self,
        message: &str,
        emit: &mut dyn FnMut(String),
        retry: bool,
    ) -> Result<Reply> {
        let parsed: Value = serde_json::from_str(message).context("reading the message")?;
        let method = parsed.get("method").and_then(Value::as_str);
        let id = parsed.get("id").filter(|_| method.is_some()).cloned();
        let initialize = method == Some("initialize");
        let headers = self.headers(&parsed, method);
        let pairs: Vec<(&str, &str)> = headers.iter().map(|(n, v)| (*n, v.as_str())).collect();
        let mut version = None;
        let answered = std::cell::Cell::new(false);
        let mut on_event = |event: super::sse::Event| {
            let answer = is_answer(&event.data, id.as_ref());
            if initialize && answer {
                version = protocol_version(&event.data);
            }
            answered.set(answered.get() || answer);
            emit(event.data);
            if answer { Flow::Stop } else { Flow::More }
        };
        let path = self.endpoint.path.clone();
        let reply = self.exchange(
            &self.endpoint,
            "POST",
            &path,
            &pairs,
            message.as_bytes(),
            Some(&mut on_event),
        )?;
        if reply.status == 401 && retry && self.renew() {
            return self.post_message(message, emit, false);
        }
        if (200..300).contains(&reply.status) && reply.status != 202 {
            match reply.header("content-type").and_then(Kind::of) {
                Some(Kind::Json) => {
                    let text = String::from_utf8_lossy(&reply.body).trim().to_owned();
                    if initialize {
                        version = protocol_version(&text);
                    }
                    emit(text);
                }
                Some(Kind::Events) if id.is_some() && !answered.get() => {
                    bail!("the server's event stream ended before it answered the request")
                }
                Some(Kind::Events) => {}
                None if reply.body.iter().all(u8::is_ascii_whitespace) => {}
                None => bail!(
                    "the server answered with a body that is neither JSON nor an event stream"
                ),
            }
        }
        if initialize {
            self.remember(&reply, version);
        }
        Ok(reply)
    }

    /// Whether a new token was put in place.
    fn renew(&self) -> bool {
        let Some(renew) = &self.renew else {
            return false;
        };
        let _one_at_a_time = lock(&self.renewing);
        match renew() {
            Ok(token) => {
                *lock(&self.token) = Some(token);
                true
            }
            Err(_) => false,
        }
    }

    /// `GET` `endpoint` without the token: metadata a person's sign-in reads
    /// (ADR-127 §3), checked as every request is.
    pub fn get(&self, endpoint: &Endpoint) -> Result<Reply> {
        let accept = [("Accept", "application/json")];
        self.exchange(endpoint, "GET", &endpoint.path, &accept, &[], None)
    }

    /// `POST` `body` of `content_type` to `endpoint` without the server's
    /// token: a sign-in's registration and token requests (ADR-137).
    pub fn post(&self, endpoint: &Endpoint, content_type: &str, body: &[u8]) -> Result<Reply> {
        let headers = [
            ("Accept", "application/json"),
            ("Content-Type", content_type),
        ];
        self.exchange(endpoint, "POST", &endpoint.path, &headers, body, None)
    }

    fn session(&self) -> Option<String> {
        lock(&self.session).clone()
    }

    /// The headers of a `POST` of `parsed`.
    fn headers(&self, parsed: &Value, method: Option<&str>) -> Vec<(&'static str, String)> {
        let mut out = vec![
            ("Accept", "application/json, text/event-stream".to_owned()),
            ("Content-Type", "application/json".to_owned()),
        ];
        let named = parsed
            .pointer("/params/_meta/io.modelcontextprotocol~1protocolVersion")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        let version = named.clone().or_else(|| lock(&self.version).clone());
        if let Some(version) = version.filter(|v| token_value(v)) {
            out.push(("MCP-Protocol-Version", version));
        }
        if let Some(session) = self.session() {
            out.push(("Mcp-Session-Id", session));
        }
        if named.as_deref() == Some(REVISION_2026)
            && let Some(method) = method.filter(|m| token_value(m))
        {
            out.push(("Mcp-Method", method.to_owned()));
            let target = parsed
                .pointer("/params/name")
                .or_else(|| parsed.pointer("/params/uri"))
                .and_then(Value::as_str);
            if let Some(target) = target {
                out.push(("Mcp-Name", header_value(target)));
            }
        }
        if let Some(bearer) = self.bearer() {
            out.push(("Authorization", bearer));
        }
        out
    }

    /// Keep the session id and the protocol version an `initialize` answer
    /// gave.
    fn remember(&self, reply: &Reply, version: Option<String>) {
        if let Some(session) = reply.header("mcp-session-id").filter(|s| token_value(s)) {
            *lock(&self.session) = Some(session.to_owned());
        }
        if let Some(version) = version {
            *lock(&self.version) = Some(version);
        }
    }

    /// One request and its answer, over a connection made through the egress
    /// proxy's checks; a successful event stream goes to `on_event`. With no
    /// timeout, the answer may take as long as it does (the older
    /// transport's stream, which stays open).
    pub(super) fn exchange(
        &self,
        endpoint: &Endpoint,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
        on_event: Option<OnEvent<'_>>,
    ) -> Result<Reply> {
        self.exchange_within(
            endpoint,
            method,
            path,
            headers,
            body,
            on_event,
            Some(self.timeout),
        )
    }

    #[expect(clippy::too_many_arguments, reason = "one HTTP request's parts")]
    pub(super) fn exchange_within(
        &self,
        endpoint: &Endpoint,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
        on_event: Option<OnEvent<'_>>,
        timeout: Option<Duration>,
    ) -> Result<Reply> {
        let head = request_head(endpoint, method, path, headers, body.len())?;
        let tcp = self.connect(endpoint)?;
        tcp.set_read_timeout(timeout)
            .and_then(|()| tcp.set_write_timeout(Some(self.timeout)))
            .context("setting up the connection")?;
        match endpoint.scheme {
            Scheme::Http => read_reply(tcp, &head, body, on_event),
            Scheme::Https => {
                let name = ServerName::try_from(endpoint.host.clone())
                    .with_context(|| format!("{} is not a server name", endpoint.host))?;
                let conn = ClientConnection::new(self.tls.clone(), name)
                    .with_context(|| format!("starting TLS with {}", endpoint.host))?;
                read_reply(StreamOwned::new(conn, tcp), &head, body, on_event)
            }
        }
    }

    fn connect(&self, endpoint: &Endpoint) -> Result<std::net::TcpStream> {
        let addresses = CompiledPolicy::compile(&self.addresses, &self.ctx)
            .context("compiling the policy's address rules")?;
        // A loopback address is reached only when written as one and named
        // by an allow rule with its port: a person's local server.
        let loopback: Vec<SocketAddr> = endpoint
            .host
            .parse::<IpAddr>()
            .ok()
            .filter(IpAddr::is_loopback)
            .map(|ip| SocketAddr::new(ip, endpoint.port))
            .filter(|addr| openmoat_proxy::address_named_on(&addresses, *addr))
            .into_iter()
            .collect();
        openmoat_proxy::connect(
            &*self.resolver,
            &endpoint.host,
            endpoint.port,
            &addresses,
            &loopback,
            CONNECT_TIMEOUT,
        )
        .map_err(|refusal| {
            let decision = refusal.decision(&endpoint.host);
            anyhow::Error::msg(decision.reasons.join("; "))
        })
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Whether `data` is the response (a result or an error) to request `id`.
pub(super) fn is_answer(data: &str, id: Option<&Value>) -> bool {
    let Some(id) = id else {
        return false;
    };
    serde_json::from_str::<Value>(data).is_ok_and(|v| {
        v.get("id") == Some(id) && (v.get("result").is_some() || v.get("error").is_some())
    })
}

fn protocol_version(data: &str) -> Option<String> {
    let v: Value = serde_json::from_str(data).ok()?;
    v.pointer("/result/protocolVersion")?
        .as_str()
        .map(ToOwned::to_owned)
}

/// Whether `body` is a JSON-RPC error answer: what a modern server sends with
/// a `400` or `404` (an unsupported version, an unknown method, a header that
/// does not match), so the older transport is not tried.
fn modern_error(body: &[u8]) -> bool {
    serde_json::from_slice::<Value>(body)
        .is_ok_and(|v| v.pointer("/error/code").is_some_and(Value::is_i64))
}

/// A header value OpenMoat writes: visible ASCII only, so nothing the agent
/// chose can end a header or start another.
fn token_value(value: &str) -> bool {
    !value.is_empty() && value.len() <= 1024 && value.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// `value` as `Mcp-Name` carries it: as it is when it is plain visible
/// ASCII, otherwise (and when it looks like the encoded form itself) in the
/// Base64 form `=?base64?…?=` (MCP 2026-07-28, "Value Encoding").
pub(super) fn header_value(value: &str) -> String {
    let sentinel = value.starts_with("=?base64?") && value.ends_with("?=");
    if token_value(value) && !sentinel {
        return value.to_owned();
    }
    format!(
        "=?base64?{}?=",
        crate::secrets::mint::encode::base64(value.as_bytes())
    )
}

fn tls_config() -> Result<Arc<ClientConfig>> {
    let mut roots = RootCertStore::empty();
    roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("setting up TLS")?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}
