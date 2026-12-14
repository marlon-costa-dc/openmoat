//! The two bodies a Streamable HTTP server answers a `POST` with: one JSON-RPC
//! message as `application/json`, or a `text/event-stream` of them, one per
//! event's `data` (MCP's Streamable HTTP transport; the HTML Standard's
//! server-sent events). The older HTTP+SSE transport's stream (2024-11-05)
//! is read the same way, its events' types told apart.
//!
//! A stream is read as it arrives ([`Decoder`]): each event is handed on as
//! soon as its blank line comes, so a server's progress notifications reach
//! the agent before the final answer, and a `subscriptions/listen` stream,
//! which stays open, is read at all. Only whole events are handed on: a
//! stream cut in the middle of one leaves that event out, and the relay never
//! sees half a message.

/// The most one event's data may hold.
const MAX_EVENT: usize = 16 * 1024 * 1024;

/// The body's kind, from its `Content-Type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `application/json`: the body is one message (or batch).
    Json,
    /// `text/event-stream`: each event's data is one message.
    Events,
}

impl Kind {
    /// The kind `content_type` names, if it is one of the two.
    pub fn of(content_type: &str) -> Option<Self> {
        let media = content_type
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        match media.as_str() {
            "application/json" => Some(Self::Json),
            "text/event-stream" => Some(Self::Events),
            _ => None,
        }
    }
}

/// One whole event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    /// Its `event` field; empty when it has none (`message`).
    pub kind: String,
    pub data: String,
}

/// Reads an event stream as its bytes arrive.
#[derive(Debug, Default)]
pub struct Decoder {
    /// The line not ended yet.
    line: Vec<u8>,
    /// The last byte was a CR, so an LF next ends nothing more.
    after_cr: bool,
    data: Option<String>,
    kind: String,
}

impl Decoder {
    /// The events `bytes` complete, in order. Comments (`:`), `id`, `retry`
    /// and events with no data are skipped; an event too large is an error.
    pub fn feed(&mut self, bytes: &[u8]) -> Result<Vec<Event>, String> {
        let mut out = Vec::new();
        for &b in bytes {
            match b {
                b'\n' if self.after_cr => self.after_cr = false,
                b'\n' | b'\r' => {
                    self.after_cr = b == b'\r';
                    let line = std::mem::take(&mut self.line);
                    if let Some(event) = self.line_ended(&line) {
                        out.push(event);
                    }
                }
                _ => {
                    self.after_cr = false;
                    if self.line.len() >= MAX_EVENT {
                        return Err("an event larger than any OpenMoat reads".to_owned());
                    }
                    self.line.push(b);
                }
            }
        }
        Ok(out)
    }

    fn line_ended(&mut self, line: &[u8]) -> Option<Event> {
        if line.is_empty() {
            let kind = std::mem::take(&mut self.kind);
            let data = self.data.take().filter(|d| !d.is_empty())?;
            return Some(Event { kind, data });
        }
        if line.starts_with(b":") {
            return None;
        }
        let text = String::from_utf8_lossy(line);
        let (field, value) = text.split_once(':').unwrap_or((&text, ""));
        let value = value.strip_prefix(' ').unwrap_or(value);
        match field {
            "data" => {
                let data = self.data.get_or_insert_with(String::new);
                if !data.is_empty() {
                    data.push('\n');
                }
                data.push_str(value);
            }
            "event" => value.clone_into(&mut self.kind),
            _ => {}
        }
        None
    }
}

/// The data of every whole event in `stream`, in order (see [`Decoder`]).
#[cfg(test)]
pub fn events(stream: &[u8]) -> Vec<String> {
    Decoder::default()
        .feed(stream)
        .unwrap_or_default()
        .into_iter()
        .map(|e| e.data)
        .collect()
}
