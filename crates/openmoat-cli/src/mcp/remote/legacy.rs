//! The older HTTP+SSE transport (MCP 2024-11-05, deprecated since
//! 2025-03-26), for a server that answers the first `POST` as only it would
//! (ADR-137). Several agents' remote entries still default to it (an entry
//! with no transport, or a `url` beside an `httpUrl`; ADR-137 lists them).
//!
//! A `GET` to the pinned URL opens an event stream whose first event,
//! `endpoint`, names where messages are posted; every answer comes back on
//! that stream as a `message` event, which goes to the relay as the server's
//! output. The endpoint must be on the pinned URL's own origin: it gets the
//! token, so an endpoint elsewhere is refused and nothing is posted to it.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::time::Duration;

use anyhow::{Result, bail};
use openmoat_proxy::Endpoint;

use super::http::Flow;
use super::transport::Transport;

/// How long the stream may take to name its endpoint.
const ENDPOINT_WAIT: Duration = Duration::from_secs(30);

/// One open stream of the older transport.
pub struct Stream {
    /// Where messages are posted.
    post_to: Endpoint,
    /// Set once the server's stream has ended.
    closed: Arc<AtomicBool>,
}

/// Open the stream and wait for its endpoint.
pub fn open(transport: &Arc<Transport>) -> Result<Arc<Stream>> {
    let (tx, rx) = mpsc::channel::<Result<String, String>>();
    let closed = Arc::new(AtomicBool::new(false));
    let (t, done) = (Arc::clone(transport), Arc::clone(&closed));
    std::thread::spawn(move || {
        let mut named = false;
        let bearer = t.bearer();
        let mut headers = vec![("Accept", "text/event-stream")];
        if let Some(bearer) = &bearer {
            headers.push(("Authorization", bearer.as_str()));
        }
        let endpoint = t.endpoint.clone();
        let mut on_event = |event: super::sse::Event| {
            if !named {
                named = true;
                if event.kind == "endpoint" {
                    let _ = tx.send(Ok(event.data));
                    return Flow::More;
                }
                let _ = tx.send(Err(
                    "the server's stream did not name an endpoint".to_owned()
                ));
                return Flow::Stop;
            }
            if matches!(event.kind.as_str(), "" | "message")
                && let Some(listen) = &t.listen
            {
                listen(event.data);
            }
            Flow::More
        };
        // The stream stays open for as long as the server keeps it.
        let reply = t.exchange_within(
            &endpoint,
            "GET",
            &endpoint.path,
            &headers,
            &[],
            Some(&mut on_event),
            None,
        );
        let why = match reply {
            Ok(reply) if !(200..300).contains(&reply.status) => {
                format!("the server answered HTTP {}", reply.status)
            }
            Ok(_) => "the server closed its event stream".to_owned(),
            Err(e) => format!("{e:#}"),
        };
        done.store(true, Ordering::SeqCst);
        if !named {
            let _ = tx.send(Err(why));
        }
    });
    let named = match rx.recv_timeout(ENDPOINT_WAIT) {
        Ok(Ok(named)) => named,
        Ok(Err(why)) => bail!("neither Streamable HTTP nor the older HTTP+SSE transport: {why}"),
        Err(_) => bail!("the server's event stream named no endpoint in time"),
    };
    Ok(Arc::new(Stream {
        post_to: resolve(&transport.endpoint, &named)?,
        closed,
    }))
}

/// Post `message` to the stream's endpoint; its answer comes on the stream.
pub fn send(transport: &Arc<Transport>, stream: &Stream, message: &str) -> Result<()> {
    if stream.closed.load(Ordering::SeqCst) {
        transport
            .legacy
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        bail!("the server closed its event stream; the agent must connect again");
    }
    let bearer = transport.bearer();
    let mut headers = vec![("Content-Type", "application/json")];
    if let Some(bearer) = &bearer {
        headers.push(("Authorization", bearer.as_str()));
    }
    let reply = transport.exchange(
        &stream.post_to,
        "POST",
        &stream.post_to.path,
        &headers,
        message.as_bytes(),
        None,
    )?;
    match reply.status {
        200..=299 => Ok(()),
        401 | 403 => bail!("{}", super::discovery::sign_in_needed(&reply)),
        status => bail!("the server answered HTTP {status}"),
    }
}

/// Where the `endpoint` event's `reference` points, against the stream's
/// URL `server`: only a place on the same origin.
pub fn resolve(server: &Endpoint, reference: &str) -> Result<Endpoint> {
    let reference = reference.trim();
    if reference.is_empty() || reference.bytes().any(|b| !(0x21..=0x7e).contains(&b)) {
        bail!("the server's stream named an endpoint OpenMoat cannot read");
    }
    let lower = reference.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        let named = super::endpoint(reference)?;
        if super::origin(&named) != super::origin(server) {
            bail!(
                "the server's stream named an endpoint on {}, not on {}; OpenMoat posts only to \
                 the pinned origin",
                super::origin(&named),
                super::origin(server)
            );
        }
        return Ok(named);
    }
    // A scheme of its own (`file:`, `data:`) or a network path (`//host`).
    let first = reference.split(['/', '?']).next().unwrap_or("");
    if reference.starts_with("//") || first.contains(':') {
        bail!("the server's stream named an endpoint on another origin");
    }
    let path = if reference.starts_with('/') {
        reference.to_owned()
    } else {
        let base = server.path.split('?').next().unwrap_or("/");
        let dir = base.rsplit_once('/').map_or("", |(dir, _)| dir);
        format!("{dir}/{reference}")
    };
    Ok(Endpoint {
        path,
        ..server.clone()
    })
}
