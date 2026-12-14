//! A brokered value coming back (ADR-043): the answer to a request the value
//! went into is read before it reaches the agent, and stopped where it holds
//! a value. A server that echoes the request (a debugging endpoint, an error
//! page quoting a header) would otherwise hand the agent what the broker
//! keeps from it.
//!
//! The answer is released as it arrives, less its last bytes: as many as the
//! longest value has, minus one. Whatever is released has been searched
//! together with what came before it, so no released byte starts a whole
//! value; a value split across reads is caught when its last part arrives.
//! Matching is on exact bytes, like the leak check: a value the server
//! encodes (base64, JSON escapes, compression) is not recognised
//! (`docs/THREAT_MODEL.md`). Every request a value went into asks for
//! `Accept-Encoding: identity` in place of the client's codings
//! ([`Broker::inject`]), on plain HTTP and in a terminated tunnel alike; a
//! terminated tunnel also cuts an answer that comes back encoded
//! (`exchange/response.rs`), while plain HTTP relays it as the server sent it.

use zeroize::Zeroizing;

use super::Broker;

impl Broker {
    /// The id of the first brokered secret whose value, current or replaced
    /// (ADR-087), occurs in `bytes`.
    pub(crate) fn value_in(&self, bytes: &[u8]) -> Option<&str> {
        self.held
            .iter()
            .find(|h| h.value_in(bytes))
            .map(|h| h.secret.id.as_str())
    }

    /// One byte less than the longest value: what a stream keeps back.
    fn keep(&self) -> usize {
        self.held
            .iter()
            .map(super::Held::longest_value)
            .max()
            .unwrap_or(0)
            .saturating_sub(1)
    }
}

/// Holds back the end of a stream until it is known not to start a value.
pub(crate) struct Holdback<'a> {
    broker: &'a Broker,
    /// Searched but not released yet. It may hold part of a value: zeroed.
    pending: Zeroizing<Vec<u8>>,
}

impl<'a> Holdback<'a> {
    pub(crate) fn new(broker: &'a Broker) -> Self {
        Self {
            broker,
            pending: Zeroizing::new(Vec::new()),
        }
    }

    /// Take the next `data`; the bytes now safe to release, or the id of the
    /// secret whose value the stream holds. How much is kept back is asked
    /// each time: a value renewed meanwhile may be longer.
    pub(crate) fn push(&mut self, data: &[u8]) -> Result<Zeroizing<Vec<u8>>, &'a str> {
        self.pending.extend_from_slice(data);
        if let Some(id) = self.broker.value_in(&self.pending) {
            return Err(id);
        }
        let release = self.pending.len().saturating_sub(self.broker.keep());
        let rest = Zeroizing::new(self.pending[release..].to_vec());
        self.pending.truncate(release);
        Ok(std::mem::replace(&mut self.pending, rest))
    }

    /// The stream ended: what is still held, already searched.
    pub(crate) fn finish(self) -> Zeroizing<Vec<u8>> {
        self.pending
    }
}

/// The reason of the row an answer stopped before a value leaves.
pub(crate) fn value_came_back(host: &str, id: &str) -> String {
    format!(
        "the answer from {host} holds the value of secret `{id}`; it was stopped before the value \
         reached the client"
    )
}

/// A plain-HTTP answer to a request a value went into (ADR-020), searched as
/// a terminated tunnel's is: the bytes the upstream sends pass a
/// [`Holdback`], and the connection closes before a value. `leaked` is told
/// the secret's id once, to record the refusal. The raw stream is searched,
/// framing and all: a value the server splits across chunks of a chunked body
/// is not recognised here (the terminated path reads the framing).
pub(crate) struct Echo<'a, F: FnMut(&str) + Send> {
    hold: Option<Holdback<'a>>,
    leaked: F,
}

impl<'a, F: FnMut(&str) + Send> Echo<'a, F> {
    pub(crate) fn new(broker: &'a Broker, leaked: F) -> Self {
        Self {
            hold: Some(Holdback::new(broker)),
            leaked,
        }
    }
}

impl<F: FnMut(&str) + Send> crate::tunnel::Answer for Echo<'_, F> {
    fn pass(&mut self, chunk: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        match self.hold.as_mut()?.push(chunk) {
            Ok(release) => Some(release),
            Err(id) => {
                self.hold = None;
                (self.leaked)(id);
                None
            }
        }
    }

    fn end(&mut self) -> Zeroizing<Vec<u8>> {
        self.hold.take().map(Holdback::finish).unwrap_or_default()
    }
}
